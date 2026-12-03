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

``GETS`` is one GET through each guarded factory; the two factories' legs are built on it,
and so is every suite that drives both factories alike.

Beside the legs: ``HOST_FACES``, the one table of the resolver faces that read a host
another party named, as the corpus replays call them.

The peer suite (``test_peer_trust.py``) drives every leg at a live test-CA peer
(``peernet.trust_tests``), and the in-process cases (``test_trust_parameter.py``) drive
every leg at a loopback origin. A leg added here is driven by both.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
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

from . import peernet
from .client import ASYNC_FACE, FACES, SYNC_FACE, Face, agent_config, fetch_once
from .exchange import DISCOVER_PATH

if TYPE_CHECKING:
    from collections.abc import Callable

    #: A GET of a URL through one of the guarded factories, with ``verify`` as its trust
    #: parameter.
    Get = Callable[..., httpx.Response]

Leg = peernet.Leg
Verify = peernet.Verify


#: The per-request timeout of a :data:`GETS` call: a dial that went around the guard would
#: wait on the network, and this ends it as a timeout, never as the guard's refusal.
TIMEOUT_S = 2.0


def _get_leg(target: peernet.Target) -> Callable[[Any], Any]:
    """The call a guarded transport's leg makes on its client: one GET of ``/leg``."""
    return lambda client: client.get(f"{target.url}/leg")


def _guarded_get(face: Face, factory: Callable[..., Any]) -> Get:
    def get(url: str, verify: Verify = None, **request: Any) -> httpx.Response:
        client = factory(verify=verify, timeout=TIMEOUT_S)
        response: httpx.Response = face.closing(client, lambda c: c.get(url, **request))
        return response

    return get


#: One GET through each of the SDK's public guarded factories, by the factory's name, for
#: the suites that drive both alike. Each builds a client from its factory with ``verify``
#: as its trust parameter, sends one GET of a URL and closes the client, running the async
#: one's loop to completion, so a test drives either the same way and a refusal raises out
#: of the call. Any other keyword goes to the client's ``get``.
GETS: dict[str, Get] = {
    "guarded_client": _guarded_get(SYNC_FACE, guarded_client),
    "guarded_async_client": _guarded_get(ASYNC_FACE, guarded_async_client),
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


def _license(target: peernet.Target, verify: Verify) -> object:
    lic = License(uri=f"{target.url}/license", uri_digest="sha256:" + "0" * 64)
    return read_license_document(lic, verify=verify)


def _offer_directory(target: peernet.Target, verify: Verify) -> object:
    return fetch_once(create_wba_offer_directory_fetch(verify=verify), target.host)


def _wba_key(target: peernet.Target, verify: Verify) -> object:
    resolver = (
        WBAKeyResolver() if verify is None else WBAKeyResolver(http=guarded_client(verify=verify))
    )
    return resolver.resolve("thumbprint", target.url)


def _signed_content_url(target: peernet.Target) -> str:
    return sign_ed25519_signed_url(
        f"{target.url}/content/asset",
        seed=Ed25519PrivateKey.generate().private_bytes_raw(),
        kid="edge-key",
        agent_id="agent",
        exp=4102444800,
    )


def _client_legs(face: Face) -> list[Leg]:
    def leg(
        name: str, call: Callable[[Any, peernet.Target], Any], path: str, *, unguarded: bool = False
    ) -> Leg:
        def drive(target: peernet.Target, verify: Verify) -> object:
            client = face.own("Client", agent_config(base_url=target.url), verify)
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


def _gets_leg(get: Get) -> Callable[[peernet.Target, Verify], object]:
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
