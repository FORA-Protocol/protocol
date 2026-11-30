"""One trust source for every leg the SDK builds, pinned against a private-CA peer.

The peer (``peernet.serve``) serves a leaf signed by the run's test CA, which no default
trust store holds. Every leg below is driven twice through the public API, by
``peernet.trust_tests``. With no trust parameter, the leg refuses the peer: the peer
accepted the connection, so the dial reached it (through the guard, on a guarded leg), and
then no TLS handshake completed and no request arrived; a leg that reports failures
reports the untrusted issuer, and the offer-directory fetch returns ``None``. With
``verify=`` set to the test CA, the request reaches the peer at the path the leg reads.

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

if TYPE_CHECKING:
    from collections.abc import Callable

pytestmark = pytest.mark.peer

Leg = peernet.Leg
Verify = peernet.Verify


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
        return await fetch(peer.host)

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
            lambda c, p: c.discover({"exchange": p.host, "uris": ["https://pub.example/a"]}),
            "POST",
            "/fora.v1.ExchangeService/DiscoverResources",
        ),
        leg("guarded", lambda c, p: c.fetch(_signed_content_url(p)), "GET", "/content/asset"),
        leg("requirements", lambda c, p: c.register({"exchange": p.host}), "GET", WellKnownPath),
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
    Leg("read_manifest", lambda p, v: read_manifest(p.host, verify=v), "GET", WellKnownPath),
    Leg(
        "read_wba_directory",
        lambda p, v: read_wba_directory(p.host, verify=v),
        "GET",
        WBA_DIRECTORY_PATH,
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
        lambda p, v: WellKnownEndpointResolver(verify=v).resolve_endpoint(p.host),
        "GET",
        WellKnownPath,
    ),
    Leg(
        "WellKnownRequirementsReader",
        lambda p, v: WellKnownRequirementsReader(verify=v).resolve_registration_requirements(
            p.host
        ),
        "GET",
        WellKnownPath,
    ),
    Leg(
        "create_wba_offer_directory_fetch",
        _offer_directory,
        "GET",
        WBA_DIRECTORY_PATH,
        reports=False,
    ),
    Leg("WBAKeyResolver", _wba_key, "GET", WBA_DIRECTORY_PATH),
    *_client_legs(is_async=True),
    *_client_legs(is_async=False),
]


(
    test_with_no_trust_parameter_the_leg_refuses_the_test_ca,
    test_with_the_test_ca_as_trust_parameter_the_leg_reaches_the_peer,
) = peernet.trust_tests(LEGS)
