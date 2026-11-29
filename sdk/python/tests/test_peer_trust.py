"""One trust source for every leg the SDK builds, pinned against a private-CA peer.

The peer (``peernet.serve``) serves a leaf signed by the run's test CA, which no default
trust store holds. Every leg below is driven twice through the public API. With no trust
parameter, the leg refuses the peer: the peer accepted the connection, so the SSRF guard
let the dial through, and then no TLS handshake completed and no request arrived, and a
leg that reports failures reports a certificate verification failure. With ``verify=``
set to the test CA, the request reaches the peer at the path the leg reads.

The legs, which are every place the SDK builds an HTTP client or transport itself:

- the guarded factories: ``ssrf_guard``, ``async_ssrf_guard``, ``guarded_client``,
  ``guarded_async_client``;
- the resolver faces that build their own default client: ``read_manifest``,
  ``read_wba_directory``, ``read_revocation_list``, ``read_license_document``,
  ``WellKnownKeyResolver`` (on ``default_client``), ``WellKnownEndpointResolver``,
  ``WellKnownRequirementsReader`` and ``create_wba_offer_directory_fetch``;
- ``WBAKeyResolver``, which takes no ``verify``: its default is ``guarded_client()``, and
  a caller that needs other roots passes ``http=guarded_client(verify=...)``, the SDK's
  own guarded client, so that is the route tested here;
- the async and the sync ``Client``: the home leg (``discover``), the guarded leg (the
  delivery ``fetch``, on the same guarded client as the offer-derived calls) and the
  default registration-requirements reader (``register``). ``BrokerClient``,
  ``CatalogClient`` and ``AdminClient`` share ``Client``'s constructor.
"""

from __future__ import annotations

import asyncio
import ssl
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import httpx
import peernet
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_client import _config
from wire.models import License

import fora_sdk.sync as sync_client
from fora_sdk.client import Client
from fora_sdk.resolvers import (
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

if TYPE_CHECKING:
    from collections.abc import Callable

pytestmark = pytest.mark.peer

_MANIFEST = "/.well-known/fora.json"
_DIRECTORY = "/.well-known/http-message-signatures-directory"

Verify = ssl.SSLContext | None


@dataclass(frozen=True)
class Leg:
    """One leg: how to drive it at a peer, the request it sends, and whether it reports a
    failure at all (an offer-directory fetch contains every failure as ``None``)."""

    name: str
    drive: Callable[[peernet.Peer, Verify], object]
    method: str
    path: str
    reports: bool = True


def _get(client: httpx.Client, peer: peernet.Peer) -> None:
    with client:
        client.get(f"{peer.url}/leg")


async def _aget(client: httpx.AsyncClient, peer: peernet.Peer) -> None:
    async with client:
        await client.get(f"{peer.url}/leg")


def _license(peer: peernet.Peer, verify: Verify) -> object:
    lic = License(uri=f"{peer.url}/license", uri_digest="sha256:" + "0" * 64)
    return read_license_document(lic, verify=verify)


def _offer_directory(peer: peernet.Peer, verify: Verify) -> object:
    fetch = create_wba_offer_directory_fetch(verify=verify)

    async def go() -> object:
        return await fetch(peer.authority)

    return asyncio.run(go())


def _wba_key(peer: peernet.Peer, verify: Verify) -> object:
    resolver = (
        WBAKeyResolver() if verify is None else WBAKeyResolver(http=guarded_client(verify=verify))
    )
    return resolver.resolve("thumbprint", peer.url)


def _client(peer: peernet.Peer, verify: Verify, *, is_async: bool) -> Any:
    config = _config(base_url=peer.url)
    if is_async:
        return Client(config, verify=verify)
    return sync_client.Client(config, verify=verify)


def _run(client: Any, call: Callable[[Any], Any], *, is_async: bool) -> object:
    """Run one verb on ``client`` and close it, on whichever face it is."""
    if not is_async:
        with client:
            return call(client)

    async def go() -> object:
        async with client:
            return await call(client)

    return asyncio.run(go())


def _signed_content_url(peer: peernet.Peer) -> str:
    return sign_ed25519_signed_url(
        f"{peer.url}/content/asset",
        seed=Ed25519PrivateKey.generate().private_bytes_raw(),
        kid="edge-key",
        agent_id="agent",
        exp=4102444800,
    )


def _client_legs(*, is_async: bool) -> list[Leg]:
    face = "async" if is_async else "sync"

    def leg(name: str, call: Callable[[Any, peernet.Peer], Any], method: str, path: str) -> Leg:
        def drive(peer: peernet.Peer, verify: Verify) -> object:
            client = _client(peer, verify, is_async=is_async)
            return _run(client, lambda c: call(c, peer), is_async=is_async)

        return Leg(f"{face}-Client-{name}", drive, method, path)

    return [
        leg(
            "home",
            lambda c, p: c.discover({"exchange": p.authority, "uris": ["https://pub.example/a"]}),
            "POST",
            "/fora.v1.ExchangeService/DiscoverResources",
        ),
        leg("guarded", lambda c, p: c.fetch(_signed_content_url(p)), "GET", "/content/asset"),
        leg("requirements", lambda c, p: c.register({"exchange": p.authority}), "GET", _MANIFEST),
    ]


LEGS = [
    Leg(
        "ssrf_guard",
        lambda p, v: _get(httpx.Client(transport=ssrf_guard(verify=v)), p),
        "GET",
        "/leg",
    ),
    Leg(
        "async_ssrf_guard",
        lambda p, v: asyncio.run(_aget(httpx.AsyncClient(transport=async_ssrf_guard(verify=v)), p)),
        "GET",
        "/leg",
    ),
    Leg("guarded_client", lambda p, v: _get(guarded_client(verify=v), p), "GET", "/leg"),
    Leg(
        "guarded_async_client",
        lambda p, v: asyncio.run(_aget(guarded_async_client(verify=v), p)),
        "GET",
        "/leg",
    ),
    Leg("read_manifest", lambda p, v: read_manifest(p.authority, verify=v), "GET", _MANIFEST),
    Leg(
        "read_wba_directory",
        lambda p, v: read_wba_directory(p.authority, verify=v),
        "GET",
        _DIRECTORY,
    ),
    Leg(
        "read_revocation_list",
        lambda p, v: read_revocation_list(f"{p.url}/revocation", verify=v),
        "GET",
        "/revocation",
    ),
    Leg("read_license_document", _license, "GET", "/license"),
    Leg(
        "WellKnownKeyResolver",
        lambda p, v: WellKnownKeyResolver(f"{p.url}/jwks", verify=v).resolve("kid"),
        "GET",
        "/jwks",
    ),
    Leg(
        "WellKnownEndpointResolver",
        lambda p, v: WellKnownEndpointResolver(verify=v).resolve_endpoint(p.authority),
        "GET",
        _MANIFEST,
    ),
    Leg(
        "WellKnownRequirementsReader",
        lambda p, v: WellKnownRequirementsReader(verify=v).resolve_registration_requirements(
            p.authority
        ),
        "GET",
        _MANIFEST,
    ),
    Leg("create_wba_offer_directory_fetch", _offer_directory, "GET", _DIRECTORY, reports=False),
    Leg("WBAKeyResolver", _wba_key, "GET", _DIRECTORY),
    *_client_legs(is_async=True),
    *_client_legs(is_async=False),
]


def _drive(leg: Leg, peer: peernet.Peer, verify: Verify) -> BaseException | None:
    """Drive ``leg`` and return what it raised. Both outcomes are expected to fail at the
    application level (the peer answers 404), so the peer's record is the verdict."""
    try:
        leg.drive(peer, verify)
    except Exception as exc:  # the verdict is read from the peer and the chain below
        return exc
    return None


def _certificate_refused(exc: BaseException | None) -> bool:
    """Whether a TLS certificate verification failure is anywhere in ``exc``'s chain."""
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(exc):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


@pytest.mark.parametrize("leg", LEGS, ids=[leg.name for leg in LEGS])
def test_with_no_trust_parameter_the_leg_refuses_the_test_ca(
    leg: Leg, monkeypatch: pytest.MonkeyPatch
) -> None:
    # httpx takes its roots from SSL_CERT_FILE when a transport leaves trust_env on. The
    # SDK reads no environment variable, so naming the test CA there changes nothing.
    monkeypatch.setenv("SSL_CERT_FILE", peernet.CA_FILE)
    with peernet.serve() as peer:
        raised = _drive(leg, peer, None)

        assert peer.accepted() >= 1, "the dial never reached the peer: the guard refused it"
        assert peer.handshakes() == 0
        assert peer.received() == []
        if leg.reports:
            assert _certificate_refused(raised), repr(raised)


@pytest.mark.parametrize("leg", LEGS, ids=[leg.name for leg in LEGS])
def test_with_the_test_ca_as_trust_parameter_the_leg_reaches_the_peer(leg: Leg) -> None:
    with peernet.serve() as peer:
        _drive(leg, peer, peernet.trust())

        assert peernet.Received(leg.method, leg.path) in peer.received(), peer.received()
