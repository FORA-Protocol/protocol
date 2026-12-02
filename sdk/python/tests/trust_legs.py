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
- the ``Client`` of each face in ``client_harness.FACES``, over the httpx client it builds
  itself: the home leg (``discover``), the guarded leg (the delivery ``fetch``, on the same
  guarded client as the offer-derived calls) and the default registration-requirements
  reader (``register``). ``BrokerClient``, ``CatalogClient`` and ``AdminClient`` share
  ``Client``'s constructor.

The peer suite (``test_peer_trust.py``) drives every leg at a live test-CA peer
(``peernet.trust_tests``), and the in-process cases (``test_trust_parameter.py``) drive
every leg at a loopback origin. A leg added here is driven by both.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

import httpx
import peernet
from client_harness import FACES, Face
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from exchange_harness import DISCOVER_PATH, client_config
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

if TYPE_CHECKING:
    from collections.abc import Callable

Leg = peernet.Leg
Verify = peernet.Verify

#: The faces the guarded factories' legs run on: an async factory's client on the async
#: face, a sync one's on the sync face.
_ASYNC, _SYNC = FACES


def _get_leg(target: peernet.Target) -> Callable[[Any], Any]:
    """The call a guarded factory's leg makes on its client: one GET of ``/leg``."""
    return lambda client: client.get(f"{target.url}/leg")


def _license(target: peernet.Target, verify: Verify) -> object:
    lic = License(uri=f"{target.url}/license", uri_digest="sha256:" + "0" * 64)
    return read_license_document(lic, verify=verify)


def _offer_directory(target: peernet.Target, verify: Verify) -> object:
    fetch = create_wba_offer_directory_fetch(verify=verify)

    async def go() -> object:
        return await fetch(target.host)

    return asyncio.run(go())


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
            client = face.own("Client", client_config(base_url=target.url), verify)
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


#: Every leg the SDK builds that takes the trust parameter.
LEGS = [
    Leg(
        "ssrf_guard",
        lambda p, v: _SYNC.closing(httpx.Client(transport=ssrf_guard(verify=v)), _get_leg(p)),
        "/leg",
    ),
    Leg(
        "async_ssrf_guard",
        lambda p, v: _ASYNC.closing(
            httpx.AsyncClient(transport=async_ssrf_guard(verify=v)), _get_leg(p)
        ),
        "/leg",
    ),
    Leg(
        "guarded_client", lambda p, v: _SYNC.closing(guarded_client(verify=v), _get_leg(p)), "/leg"
    ),
    Leg(
        "guarded_async_client",
        lambda p, v: _ASYNC.closing(guarded_async_client(verify=v), _get_leg(p)),
        "/leg",
    ),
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
