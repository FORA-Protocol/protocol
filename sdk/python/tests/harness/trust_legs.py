"""Every leg the SDK builds that takes the trust parameter, listed once.

The legs, which are every place the SDK builds an HTTP client or transport itself:

- the guarded factories: ``ssrf_guard``, ``async_ssrf_guard``, ``guarded_client``,
  ``guarded_async_client``;
- the resolver faces that build their own default client: ``read_manifest``,
  ``read_wba_directory``, ``read_revocation_list``, ``read_license_document``,
  ``WellKnownKeyResolver`` (on ``default_client``), ``WellKnownEndpointResolver``,
  ``WellKnownRequirementsReader`` and ``create_wba_offer_directory_fetch``;
- ``WBAKeyResolver``, which takes no ``verify``: its default is ``guarded_client()``, and
  a caller that needs other roots passes ``http=guarded_client(verify=...)``, the SDK's
  own guarded client, so that is the route driven here;
- the ``Client`` of each face in ``client.FACES``, over the httpx client it builds
  itself: the home leg (``discover``), the guarded leg (the delivery ``fetch``, on the same
  guarded client as the offer-derived calls) and the default registration-requirements
  reader (``register``). ``BrokerClient``, ``CatalogClient`` and ``AdminClient`` share
  ``Client``'s constructor.

``FACTORIES`` names the two guarded factories, each with the face its client is driven on,
and ``GETS`` is one GET through each; the two factories' legs are built on it, and so is
every suite that drives both factories alike.

Beside the legs: ``HOST_FACES``, the one table of the resolver faces that read a host
another party named, as the corpus replays call them.

The peer suite (``test_peer_trust.py``) drives every leg at a live test-CA peer
(``peernet.trust_tests``), and the in-process cases (``test_trust_parameter.py``) drive
every leg at a loopback origin. A leg added here is driven by both.

The contract both drivers share is here too: a leg (``Leg``), what it is driven at
(``Target``), what driving it came to (``Outcome``, ``drive``) and the ``capath`` form of a
trust parameter (``capath_context``). The peer harness imports it from here, never the
other way, so an in-process test that imports this module imports no peer harness.
"""

from __future__ import annotations

import ssl
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol

import httpx
import pytest
from wire.models import License

from fora_sdk.resolvers import (
    WBA_DIRECTORY_PATH,
    WBAKeyResolver,
    WellKnownEndpointResolver,
    WellKnownKeyResolver,
    WellKnownRequirementsReader,
    async_ssrf_guard,
    create_wba_offer_directory_fetch,
    guarded_async_client,
    guarded_client,
    read_license_document,
    read_manifest,
    read_revocation_list,
    read_wba_directory,
    ssrf_guard,
)
from fora_sdk.signedurl import sign_ed25519_signed_url
from fora_sdk.wire import WellKnownPath

from .client import ASYNC_FACE, FACES, SYNC_FACE, Face, agent_config, fetch_once
from .exchange import DISCOVER_PATH
from .origin import make_key

if TYPE_CHECKING:
    from collections.abc import Callable

    #: A GET of a URL through one of the guarded factories, with ``verify`` as its trust
    #: parameter.
    Get = Callable[..., httpx.Response]

#: The trust parameter a leg takes: the roots it trusts, or ``None`` for its default.
Verify = ssl.SSLContext | None


class Target(Protocol):
    """What a leg is driven at: the peer in the peer suite, or an in-process target."""

    @property
    def host(self) -> str:
        """The authority a bare-host face takes, ``<name>:<port>``."""
        ...

    @property
    def url(self) -> str:
        """``https://<host>``."""
        ...


def capath_context(directory: str) -> ssl.SSLContext:
    """A client context whose only roots are the ``capath`` directory ``directory``. OpenSSL
    reads such a directory only when a handshake looks a root up, so the context holds no
    certificate when it is built; one that does would not test that layout, and fails here."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(capath=directory)
    loaded = context.cert_store_stats()["x509"]
    if loaded != 0:
        pytest.fail(f"a context over {directory} holds {loaded} certificates before a handshake")
    return context


@dataclass(frozen=True)
class Leg:
    """One leg the SDK builds, as the private-CA cases (``trust_tests``) and the in-process
    trust cases drive it. Every such leg is listed once, in ``LEGS``.

    ``drive`` drives the leg at a target through the public API, with a trust parameter;
    ``path`` is the path of a request it sends. A soft leg answers a failed read with
    ``None`` instead of an exception (an offer-directory fetch contains every failure that
    way), so its refusal is observed at the peer alone. An unguarded leg is one the SDK
    builds without the SSRF guard, by design: the client's home leg, to the base URL the
    caller configured, and the key resolver for a fixed, operator-chosen JWKS URL. Such a
    leg dials a loopback target, so an in-process case that observes the guard's refusal
    observes the dial instead."""

    name: str
    drive: Callable[[Target, Verify], object]
    path: str
    soft: bool = False
    unguarded: bool = False


@dataclass(frozen=True)
class Outcome:
    """What driving a leg came to: the value it returned, or what it raised."""

    value: object = None
    raised: BaseException | None = None


def drive(leg: Leg, target: Target, verify: Verify) -> Outcome:
    """Drive ``leg`` at ``target`` with ``verify`` as its trust parameter."""
    try:
        return Outcome(value=leg.drive(target, verify))
    except Exception as exc:  # the verdict is read from the peer and the chain
        return Outcome(raised=exc)


#: The per-request timeout of a :data:`GETS` call: a dial that went around the guard would
#: wait on the network, and this ends it as a timeout, never as the guard's refusal.
TIMEOUT_S = 2.0


def _get_leg(target: Target) -> Callable[[Any], Any]:
    """The call a guarded transport's leg makes on its client: one GET of ``/leg``."""
    return lambda client: client.get(f"{target.url}/leg")


def _guarded_get(face: Face, factory: Callable[..., Any]) -> Get:
    def get(url: str, verify: Verify = None, **request: Any) -> httpx.Response:
        client = factory(verify=verify, timeout=TIMEOUT_S)
        response: httpx.Response = face.closing(client, lambda c: c.get(url, **request))
        return response

    return get


#: The SDK's public guarded factories, by name, each with the face its client is driven
#: on: the sync one as it is, the async one under ``asyncio.run``.
FACTORIES: dict[str, tuple[Face, Callable[..., Any]]] = {
    "guarded_client": (SYNC_FACE, guarded_client),
    "guarded_async_client": (ASYNC_FACE, guarded_async_client),
}

#: One GET through each of the SDK's public guarded factories, by the factory's name, for
#: the suites that drive both alike. Each builds a client from its factory with ``verify``
#: as its trust parameter, sends one GET of a URL and closes the client, running the async
#: one's loop to completion, so a test drives either the same way and a refusal raises out
#: of the call. Any other keyword goes to the client's ``get``.
GETS: dict[str, Get] = {
    name: _guarded_get(face, factory) for name, (face, factory) in FACTORIES.items()
}


#: The resolver faces that read a host another party named, by the name the Go corpora
#: give them (resolver-default-vectors.json and deprecated-option-vectors.json). Each
#: entry calls the face with the host and the keyword arguments a row sets: an injected
#: ``http`` client, the deprecated ``scheme`` or ``port``, an ``allow`` overlay. A row that
#: sets nothing calls the face as a caller injecting nothing does, and only an argument the
#: row sets is passed, so a deprecated argument warns only when a row names it.
HOST_FACES: dict[str, Callable[..., object]] = {
    "manifest_reader": read_manifest,
    "wba_directory_reader": read_wba_directory,
    "wellknown_endpoint_resolver": lambda host, **options: WellKnownEndpointResolver(
        **options
    ).resolve_endpoint(host),
    "registration_requirements_reader": lambda host, **options: WellKnownRequirementsReader(
        **options
    ).resolve_registration_requirements(host),
    "offer_directory_fetch": lambda host, **options: fetch_once(
        create_wba_offer_directory_fetch(**options), host
    ),
}


def _license(target: Target, verify: Verify) -> object:
    lic = License(uri=f"{target.url}/license", uri_digest="sha256:" + "0" * 64)
    return read_license_document(lic, verify=verify)


def _offer_directory(target: Target, verify: Verify) -> object:
    return fetch_once(create_wba_offer_directory_fetch(verify=verify), target.host)


def _wba_key(target: Target, verify: Verify) -> object:
    resolver = (
        WBAKeyResolver() if verify is None else WBAKeyResolver(http=guarded_client(verify=verify))
    )
    return resolver.resolve("thumbprint", target.url)


def _signed_content_url(target: Target) -> str:
    return sign_ed25519_signed_url(
        f"{target.url}/content/asset",
        seed=make_key(register=False).seed,
        kid="edge-key",
        agent_id="agent",
        exp=4102444800,
    )


def _client_legs(face: Face) -> list[Leg]:
    def leg(
        name: str, call: Callable[[Any, Target], Any], path: str, *, unguarded: bool = False
    ) -> Leg:
        def drive(target: Target, verify: Verify) -> object:
            client = face.build("Client", agent_config(base_url=target.url), verify=verify)
            return face.closing(client, lambda c: call(c, target))

        return Leg(f"{face.name}-Client-{name}", drive, path, unguarded=unguarded)

    return [
        leg(
            "home",
            lambda c, p: c.discover({"exchange": p.host, "uris": ["https://pub.example/a"]}),
            DISCOVER_PATH,
            unguarded=True,
        ),
        leg("guarded", lambda c, p: c.fetch(_signed_content_url(p)), "/content/asset"),
        leg("requirements", lambda c, p: c.register({"exchange": p.host}), WellKnownPath),
    ]


def _gets_leg(get: Get) -> Callable[[Target, Verify], object]:
    """The leg of one guarded factory: ``get`` of the target's /leg, with the trust."""
    return lambda target, verify: get(f"{target.url}/leg", verify=verify)


#: Every leg the SDK builds that takes the trust parameter.
LEGS = [
    Leg(
        "ssrf_guard",
        lambda p, v: SYNC_FACE.closing(httpx.Client(transport=ssrf_guard(verify=v)), _get_leg(p)),
        "/leg",
    ),
    Leg(
        "async_ssrf_guard",
        lambda p, v: ASYNC_FACE.closing(
            httpx.AsyncClient(transport=async_ssrf_guard(verify=v)), _get_leg(p)
        ),
        "/leg",
    ),
    *(Leg(name, _gets_leg(get), "/leg") for name, get in GETS.items()),
    Leg("read_manifest", lambda p, v: read_manifest(p.host, verify=v), WellKnownPath),
    Leg(
        "read_wba_directory",
        lambda p, v: read_wba_directory(p.host, verify=v),
        WBA_DIRECTORY_PATH,
    ),
    Leg(
        "read_revocation_list",
        lambda p, v: read_revocation_list(f"{p.url}/revocation", verify=v),
        "/revocation",
    ),
    Leg("read_license_document", _license, "/license"),
    Leg(
        "WellKnownKeyResolver",
        lambda p, v: WellKnownKeyResolver(f"{p.url}/jwks", verify=v).resolve("kid"),
        "/jwks",
        unguarded=True,
    ),
    Leg(
        "WellKnownEndpointResolver",
        lambda p, v: WellKnownEndpointResolver(verify=v).resolve_endpoint(p.host),
        WellKnownPath,
    ),
    Leg(
        "WellKnownRequirementsReader",
        lambda p, v: WellKnownRequirementsReader(verify=v).resolve_registration_requirements(
            p.host
        ),
        WellKnownPath,
    ),
    Leg(
        "create_wba_offer_directory_fetch",
        _offer_directory,
        WBA_DIRECTORY_PATH,
        soft=True,
    ),
    Leg("WBAKeyResolver", _wba_key, WBA_DIRECTORY_PATH),
    *(leg for face in FACES for leg in _client_legs(face)),
]
