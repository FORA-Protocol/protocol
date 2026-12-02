"""The two client faces every client test runs on, and the signed offers those tests buy.

BOTH faces run every case. The async client is the core and the sync module is a facade
over a blocking httpx client, and the whole point of that arrangement is that they cannot
disagree. A pre-flight written once in each, and driven through only one, is gated only
half; parametrizing a test over ``FACES`` is what holds the pair, rather than a second set
of tests somebody has to remember to add to.

A face builds each client class over the transports a test hands it (``responders``), or
over the client the SDK builds itself (``own``), so a test names the class it drives and
never chooses the async or sync class itself.
"""

from __future__ import annotations

import asyncio
import hashlib
from typing import TYPE_CHECKING, Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from exchange_harness import client_config

import fora_sdk.sync as sync_client
from fora_sdk.client import AdminClient, BrokerClient, CallError, CatalogClient, Client
from fora_sdk.core import Mode, StaticOfferKeyResolver, Verifier, sign_offer_jcs

if TYPE_CHECKING:
    import ssl
    from collections.abc import Callable, Mapping

    from responders import Transports

    from fora_sdk.client import ClientConfig

#: The clock the offer verifier reads: every offer here expires long after it.
NOW = 1_700_000_000
#: The key an offer is signed with unless a test names another.
OFFER_SEED = bytes([7]) * 32
#: The query a discovery sends unless a test names another.
DISCOVER_QUERY = {"exchange": "exchange.test", "uris": ["https://site.test/a"]}


class Face:
    """One client face, driven synchronously so both read the same in a test.

    ``classes`` maps each client class's name to the class of this face.
    """

    def __init__(self, name: str, is_async: bool, classes: Mapping[str, Any]) -> None:
        self.name = name
        self.classes = classes
        self._async = is_async

    def build(self, cls: str, config: ClientConfig, transports: Transports) -> Any:
        """The client class named ``cls`` of this face, over ``transports``."""
        http = transports.async_() if self._async else transports.sync()
        return self.classes[cls](config, http=http)

    def client(self, config: ClientConfig, transports: Transports) -> Any:
        return self.build("Client", config, transports)

    def broker(self, config: ClientConfig, transports: Transports) -> Any:
        return self.build("BrokerClient", config, transports)

    def catalog(self, config: ClientConfig, transports: Transports) -> Any:
        return self.build("CatalogClient", config, transports)

    def admin(self, config: ClientConfig, transports: Transports) -> Any:
        return self.build("AdminClient", config, transports)

    def own(self, cls: str, config: ClientConfig, verify: ssl.SSLContext | None) -> Any:
        """The client class named ``cls`` of this face, over the httpx client the SDK
        builds itself, with ``verify`` as its trust parameter."""
        return self.classes[cls](config, verify=verify)

    def closing(self, client: Any, call: Callable[[Any], Any]) -> Any:
        """``call(client)`` run on this face, with ``client`` closed when it returns or
        raises."""
        if not self._async:
            with client:
                return call(client)

        async def go() -> Any:
            async with client:
                return await call(client)

        return asyncio.run(go())

    def run(self, call: Any) -> Any:
        # The blocking face has already raised by the time this is entered (the call is
        # evaluated as the argument), and the async face raises out of asyncio.run. Both
        # land inside the caller's pytest.raises either way.
        return asyncio.run(call) if self._async else call


#: The async face: the ``fora_sdk.client`` classes, each call run under ``asyncio.run``.
ASYNC_FACE = Face(
    "async",
    True,
    {
        "Client": Client,
        "BrokerClient": BrokerClient,
        "CatalogClient": CatalogClient,
        "AdminClient": AdminClient,
    },
)
#: The blocking face: the ``fora_sdk.sync`` classes, each call run as it is.
SYNC_FACE = Face(
    "sync",
    False,
    {
        "Client": sync_client.Client,
        "BrokerClient": sync_client.BrokerClient,
        "CatalogClient": sync_client.CatalogClient,
        "AdminClient": sync_client.AdminClient,
    },
)
FACES = [ASYNC_FACE, SYNC_FACE]
FACE_IDS = [f.name for f in FACES]


def broker_config(**overrides: Any) -> ClientConfig:
    """The test agent's configuration addressed at a Broker, ``https://broker.test``."""
    return client_config(**{"base_url": "https://broker.test", **overrides})


def discover_fails(
    face: Face, transports: Transports, query: Any = None, **config: Any
) -> CallError:
    """The failure a discovery of ``query`` (a message or a ``RawBody``; by default
    ``DISCOVER_QUERY``) over ``transports`` raises, with the test agent's configuration and
    ``config`` over it."""
    client = face.client(client_config(**config), transports)
    with pytest.raises(CallError) as caught:
        face.run(client.discover(dict(DISCOVER_QUERY) if query is None else query))
    return caught.value


def signed_offer(
    exchange: str = "exchange.test",
    *,
    offer_id: str = "offer-1",
    seed: bytes = OFFER_SEED,
    **members: Any,
) -> tuple[dict[str, Any], bytes]:
    """A signed offer plus the raw public key that verifies it. ``members`` are extra
    members of the offer, inside the signature."""
    offer: dict[str, Any] = {
        "offer_id": offer_id,
        "exchange": exchange,
        "expires_at": "2099-01-01T00:00:00Z",
        **members,
    }
    signature, algorithm = sign_offer_jcs(seed=seed, offer=offer)
    public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    return {**offer, "signature": signature, "signature_algorithm": algorithm}, public


def verifier(public: bytes, exchange: str = "exchange.test") -> Verifier:
    """A strict verifier that resolves ``exchange``'s offer key to ``public``."""
    return Verifier(
        mode=Mode.STRICT,
        resolver=StaticOfferKeyResolver({exchange: public}),
        now=lambda: NOW,
    )


def unverified_offer(offer: dict[str, Any]) -> Any:
    """``offer`` surfaced by a verifier with verification off: the token a purchase takes,
    for an offer strict verification would refuse, so a test reaches the client's own
    refusal."""
    off = Verifier(mode=Mode.OFF, resolver=StaticOfferKeyResolver({}), now=lambda: NOW)
    return off.sort([offer]).verified[0]


def verify_offer(public: bytes, offer: dict[str, Any]) -> Any:
    """``offer`` verified the way a client that resolved its Exchange's key to ``public``
    would: the token a purchase takes."""
    result = verifier(public, offer["exchange"]).sort([offer])
    assert result.verified, result.rejected[0].reason if result.rejected else "no offer"
    return result.verified[0]


def issued(offer_id: str, exchange: str) -> tuple[Any, bytes]:
    """An offer issued by ``exchange`` and verified, with the public key that signed it:
    ``exchange``'s own offer key, seeded from the SHA-256 of its name, so two Exchanges
    get two keys."""
    seed = hashlib.sha256(exchange.encode()).digest()
    offer, public = signed_offer(exchange, offer_id=offer_id, seed=seed)
    return verify_offer(public, offer), public


def issued_offer(offer_id: str, exchange: str) -> Any:
    """The offer of :func:`issued`, without its key."""
    offer, _public = issued(offer_id, exchange)
    return offer
