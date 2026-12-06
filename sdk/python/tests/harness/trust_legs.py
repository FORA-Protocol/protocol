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
- the ``Client`` of each face in ``harness.faces.FACE_NAMES``, over the httpx client it builds
  itself: the home leg (``discover``), the guarded leg (the delivery ``fetch``, on the same
  guarded client as the offer-derived calls) and the default registration-requirements
  reader (``register``). ``BrokerClient``, ``CatalogClient`` and ``AdminClient`` share
  ``Client``'s constructor.

``FACTORIES`` names the two guarded factories, each with the name of the face its client is
driven on, and ``GETS`` is one GET through each; the two factories' legs are built on it,
and so is every suite that drives both factories alike.

Beside the legs: ``HOST_FACES``, the one table of the resolver faces that read a host
another party named, as the corpus replays call them.

``test_peer_trust.py`` drives every leg at a live test-CA peer (``trust_tests``), and
``test_trust_parameter.py`` drives every leg with the values the trust parameter refuses. A
leg added here is driven by both.
"""

from __future__ import annotations

import ssl
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

import httpx
import pytest
from wire.models import License

from fora_sdk import WBAKeyResolverOptions
from fora_sdk.resolvers import (
    WBA_DIRECTORY_PATH,
    SsrfError,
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

from .agent import the_agent
from .blocked import Blocked, blocked_target
from .clients import role_config
from .exchange import DISCOVER_PATH
from .faces import FACE_NAMES, Face, run_async
from .keys import key_named
from .origin import caused_by
from .peers import CA_FILE, Peer, Target

if TYPE_CHECKING:
    from collections.abc import Callable

    from wire.models import WBAFile

    from fora_sdk.resolvers import DirectoryFetch

    #: A GET of a URL through one of the guarded factories, with ``verify`` as its trust
    #: parameter.
    Get = Callable[..., httpx.Response]

#: OpenSSL's verify code for a certificate whose issuer is in no trusted store: the peer
#: serves its leaf alone, so a client that does not trust the run's CA stops there.
UNTRUSTED_ISSUER = 20

#: The trust parameter a leg takes: the roots it trusts, or ``None`` for its default.
Verify = ssl.SSLContext | None


@dataclass(frozen=True)
class Leg:
    """One leg the SDK builds, as the private-CA cases (``trust_tests``) and the refused
    trust values (``test_trust_parameter``) drive it. Every such leg is listed once, in
    ``LEGS``.

    ``drive`` drives the leg at a peer through the public API, with a trust parameter;
    ``path`` is the path of a request it sends. A soft leg answers a failed read with
    ``None`` instead of an exception (an offer-directory fetch contains every failure that
    way), so its refusal is observed at the peer alone. An ``unguarded`` leg is built without
    the SSRF guard by design: the home leg of a client, and the key resolver of a fixed,
    operator-chosen URL, dial any address."""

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


def certificate_refused(exc: BaseException | None) -> bool:
    """Whether ``exc``'s chain holds the TLS verification failure of a client that does
    not trust the run's test CA (``UNTRUSTED_ISSUER``)."""
    refused = caused_by(exc, ssl.SSLCertVerificationError)
    return isinstance(refused, ssl.SSLCertVerificationError) and (
        refused.verify_code == UNTRUSTED_ISSUER
    )


def closing(face_name: str, client: Any, call: Callable[[Any], Any]) -> Any:
    """``call(client)`` on a face of its own, named by ``face_name`` (``async`` or ``sync``),
    with ``client`` closed afterwards."""
    face = Face(face_name)
    try:
        return face.closing(client, call)
    finally:
        face.close()


#: The per-request timeout of a :data:`GETS` call: a dial that went around the guard would
#: wait on the network, and this ends it as a timeout, never as the guard's refusal.
TIMEOUT_S = 2.0


def _get_leg(target: Target) -> Callable[[Any], Any]:
    """The call a guarded transport's leg makes on its client: one GET of ``/leg``."""
    return lambda client: client.get(f"{target.url}/leg")


def _guarded_get(face_name: str, factory: Callable[..., Any]) -> Get:
    def get(url: str, verify: Verify = None, **request: Any) -> httpx.Response:
        client = factory(verify=verify, timeout=TIMEOUT_S)
        return cast("httpx.Response", closing(face_name, client, lambda c: c.get(url, **request)))

    return get


#: The SDK's public guarded factories, by name, each with the name of the face its client is
#: driven on (``closing`` takes it): the sync one as it is, the async one in an event loop.
FACTORIES: dict[str, tuple[str, Callable[..., Any]]] = {
    "guarded_client": ("sync", guarded_client),
    "guarded_async_client": ("async", guarded_async_client),
}

#: One GET through each of the SDK's public guarded factories, by the factory's name, for
#: the suites that drive both alike. Each builds a client from its factory with ``verify``
#: as its trust parameter, sends one GET of a URL and closes the client, running the async
#: one's loop to completion, so a test drives either the same way and a refusal raises out
#: of the call. Any other keyword goes to the client's ``get``.
GETS: dict[str, Get] = {
    name: _guarded_get(face_name, factory) for name, (face_name, factory) in FACTORIES.items()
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


def fetch_once(fetch: DirectoryFetch, domain: str) -> WBAFile | None:
    """What one call of ``fetch`` for ``domain`` returns, run to completion in an event loop
    of its own, typed as the fetch's result."""

    async def awaited() -> WBAFile | None:
        return await fetch(domain)

    return run_async(awaited())


def _license(target: Target, verify: Verify) -> object:
    lic = License(uri=f"{target.url}/license", uri_digest="sha256:" + "0" * 64)
    return read_license_document(lic, verify=verify)


def _offer_directory(target: Target, verify: Verify) -> object:
    return fetch_once(create_wba_offer_directory_fetch(verify=verify), target.host)


def _wba_key(target: Target, verify: Verify) -> object:
    resolver = (
        WBAKeyResolver()
        if verify is None
        else WBAKeyResolver(WBAKeyResolverOptions(http=guarded_client(verify=verify)))
    )
    return resolver.resolve("thumbprint", target.url)


def _signed_content_url(target: Target) -> str:
    return sign_ed25519_signed_url(
        f"{target.url}/content/asset",
        seed=key_named("edge-key").seed,
        kid="edge-key",
        agent_id="agent",
        exp=4102444800,
    )


def _client_legs(face_name: str) -> list[Leg]:
    def leg(name: str, call: Callable[[Any, Target], Any], path: str) -> Leg:
        def drive_it(target: Target, verify: Verify) -> object:
            face = Face(face_name)
            try:
                config = role_config("agent", target, the_agent())
                client = face.client_class("Client")(config, verify=verify)
                return face.closing(client, lambda c: call(c, target))
            finally:
                face.close()

        return Leg(f"{face_name}-Client-{name}", drive_it, path, unguarded=name == "home")

    return [
        leg(
            "home",
            lambda c, p: c.discover({"exchange": p.host, "uris": ["https://pub.example/a"]}),
            DISCOVER_PATH,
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
        lambda p, v: closing("sync", httpx.Client(transport=ssrf_guard(verify=v)), _get_leg(p)),
        "/leg",
    ),
    Leg(
        "async_ssrf_guard",
        lambda p, v: closing(
            "async", httpx.AsyncClient(transport=async_ssrf_guard(verify=v)), _get_leg(p)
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
    *(leg for name in FACE_NAMES for leg in _client_legs(name)),
]

#: The forms of the test CA the second private-CA case passes as the trust parameter.
_TRUST_FORMS: dict[str, Callable[[Peer], ssl.SSLContext]] = {
    "a CA file": lambda peer: peer.trust,
    "a capath directory": lambda peer: peer.capath_trust,
}


def _context_without_checks() -> ssl.SSLContext:
    """What httpx builds for ``verify=False``: no certificate check, no hostname check."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _context_without_hostname_check() -> ssl.SSLContext:
    """A context that checks the chain but accepts a certificate for any name."""
    context = ssl.create_default_context()
    context.check_hostname = False
    return context


def _context_with_optional_certificate() -> ssl.SSLContext:
    """A context whose certificate mode is not ``CERT_REQUIRED``, with the hostname check."""
    context = ssl.create_default_context()
    context.verify_mode = ssl.CERT_OPTIONAL
    return context


#: Values that are not a trust context, by name: each leg refuses them with ``TypeError``.
NOT_A_CONTEXT = {"False": False, "True": True, "a CA file path": "/etc/ssl/cert.pem"}

#: Contexts that do not check the peer, by name: each leg refuses them with ``ValueError``.
UNCHECKED_CONTEXTS = {
    "CERT_NONE": _context_without_checks,
    "no hostname check": _context_without_hostname_check,
    "CERT_OPTIONAL": _context_with_optional_certificate,
}

#: Contexts and values every leg accepts, by name.
ACCEPTED: dict[str, Callable[[], Verify]] = {
    "a default context": ssl.create_default_context,
    "None": lambda: None,
}


def trust_tests() -> tuple[Callable[..., None], Callable[..., None], Callable[..., None]]:
    """The three cases of each leg, as three parametrized test functions for a peer test
    module to bind to its own ``test_`` names.

    Without the trust parameter the leg's TLS check refuses the test CA: the peer
    accepted the connection, so the dial reached it, and then no handshake completed and
    no request arrived; a leg reports the untrusted issuer, and a soft leg returns
    ``None``. With the parameter set to the test CA, the peer receives a request for the
    leg's path, at any point in the sequence, whatever the leg then returns: the peer
    answers 404. The second case runs with the test CA as a CA file and as the roots of a
    ``capath`` directory, which the context loads only at the handshake: a leg that read a
    context with no loaded certificate as certifi's bundle would refuse the peer there.
    The proxy variables name a listener of the harness's own throughout, and the ``peers``
    fixture fails a test that connects to it: no leg the SDK builds takes a proxy from the
    environment.

    The third case sets the trust parameter to a context that holds an unrelated root, at
    the ``blocked`` target. The peer suite cannot show this by reaching its peer, whose
    address the guard passes: a leg that dropped the guard when the parameter is set would
    still reach it. A guarded leg must refuse with the guard's own refusal and open no
    connection. A leg built without the guard by design dials the peer instead, which shows
    that it accepted the context and that the peer counts the connections it is sent."""
    ids = [leg.name for leg in LEGS]

    @pytest.mark.parametrize("leg", LEGS, ids=ids)
    def refuses(leg: Leg, peer: Peer, monkeypatch: pytest.MonkeyPatch) -> None:
        # httpx takes its roots from SSL_CERT_FILE when a transport leaves trust_env on.
        # The SDK reads no environment variable, so naming the test CA there changes nothing.
        monkeypatch.setenv("SSL_CERT_FILE", CA_FILE)
        outcome = drive(leg, peer, None)

        assert peer.connections >= 1, f"the dial never reached the peer: {outcome!r}"
        assert peer.handshakes == 0
        assert peer.requests == []
        if leg.soft:
            assert outcome == Outcome(), repr(outcome)
        else:
            assert certificate_refused(outcome.raised), repr(outcome.raised)

    @pytest.mark.parametrize("trust", _TRUST_FORMS.values(), ids=_TRUST_FORMS.keys())
    @pytest.mark.parametrize("leg", LEGS, ids=ids)
    def reaches(leg: Leg, trust: Callable[[Peer], ssl.SSLContext], peer: Peer) -> None:
        outcome = drive(leg, peer, trust(peer))

        assert leg.path in [r.path for r in peer.requests], (peer.requests, outcome)

    @pytest.mark.parametrize("leg", LEGS, ids=ids)
    def keeps_guard(leg: Leg, peer: Peer, blocked: Blocked) -> None:
        verify = ssl.create_default_context()
        if leg.unguarded:
            drive(leg, peer, verify)
            assert peer.connections >= 1, (
                f"the leg, built without the guard, never dialled {peer.host}"
            )
            return
        outcome = drive(leg, blocked_target(blocked), verify)

        assert blocked.connections == 0, "the leg opened a connection to the blocked target"
        if leg.soft:
            assert outcome == Outcome(), repr(outcome)
        else:
            assert isinstance(caused_by(outcome.raised, SsrfError), SsrfError), repr(outcome)

    return refuses, reaches, keeps_guard
