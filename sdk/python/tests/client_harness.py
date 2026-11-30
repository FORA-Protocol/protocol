"""The client suites' shared faces, configuration and offers.

Every client case runs on both faces: the async client is the core and the sync module a
facade over a blocking httpx client, and parametrizing over :data:`FACES` is what keeps
the two from disagreeing. :func:`client_config` is the configuration every signing client
in the suites starts from, and the offer builders sign and verify an offer the way a
client that resolved the Exchange's key would.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any, Protocol

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import fora_sdk.sync as sync_client
from fora_sdk.client import (
    AdminClient,
    BrokerClient,
    CallError,
    CatalogClient,
    Client,
    ClientConfig,
)
from fora_sdk.core import Mode, StaticOfferKeyResolver, Verifier, sign_offer_jcs
from fora_sdk.keyresolver import StaticKeyResolver
from fora_sdk.resolvers import RegistrationRequirements
from fora_sdk.signing_transport import SigningTransport

if TYPE_CHECKING:
    import httpx
    from recorder import Recorder

REQUESTER = {"id": "agent-1", "domain": "agent.test", "type": "REQUESTER_TYPE_AGENT"}
AGENT_SEED = bytes(range(32))
#: The key id and Signature-Agent directory the suites' agent signs as.
AGENT_KEYID = "agent.v1"
AGENT_DIRECTORY = "https://agent.test"
AGENT_PUBLIC = Ed25519PrivateKey.from_private_bytes(AGENT_SEED).public_key().public_bytes_raw()
#: The instant the suites' verifiers read as now.
NOW = 1_700_000_000


class HttpSource(Protocol):
    """What a face builds its client over: a :class:`recorder.Recorder` or a
    :class:`signed_peer.SignedPeer`."""

    def sync(self) -> httpx.Client: ...

    def async_(self) -> httpx.AsyncClient: ...


#: Each client class, by the name a test asks for, on the async face and the sync one.
CLASSES: dict[str, tuple[Any, Any]] = {
    "Client": (Client, sync_client.Client),
    "BrokerClient": (BrokerClient, sync_client.BrokerClient),
    "CatalogClient": (CatalogClient, sync_client.CatalogClient),
    "AdminClient": (AdminClient, sync_client.AdminClient),
}


class Face:
    """One client face, driven synchronously so both read the same in a test."""

    def __init__(self, name: str, is_async: bool) -> None:
        self.name = name
        self.is_async = is_async

    def make(self, kind: str, config: ClientConfig, http: HttpSource) -> Any:
        """This face's client of the class named ``kind`` (``Client``, ``BrokerClient``,
        ``CatalogClient`` or ``AdminClient``), configured by ``config``, sending through
        ``http``."""
        cls = self.classes()[kind]
        return cls(config, http=http.async_() if self.is_async else http.sync())

    def classes(self) -> dict[str, Any]:
        """This face's client class of each name in :data:`CLASSES`."""
        return {kind: pair[0 if self.is_async else 1] for kind, pair in CLASSES.items()}

    def client(self, config: ClientConfig, http: HttpSource) -> Any:
        return self.make("Client", config, http)

    def broker(self, config: ClientConfig, http: HttpSource) -> Any:
        return self.make("BrokerClient", config, http)

    def catalog(self, config: ClientConfig, http: HttpSource) -> Any:
        return self.make("CatalogClient", config, http)

    def admin(self, config: ClientConfig, http: HttpSource) -> Any:
        return self.make("AdminClient", config, http)

    def run(self, call: Any) -> Any:
        """Run ``call``. The blocking face has already run it, as the argument; the async
        face runs it here, so a raise lands in the caller's ``pytest.raises`` either way."""
        return asyncio.run(call) if self.is_async else call


FACES = [Face("async", True), Face("sync", False)]
FACE_IDS = [f.name for f in FACES]


def agent_signer(directory: str = AGENT_DIRECTORY) -> SigningTransport:
    """The suites' agent, signing as :data:`AGENT_KEYID` and naming ``directory``."""
    return SigningTransport(signer_seed=AGENT_SEED, keyid=AGENT_KEYID, signature_agent=directory)


def agent_keys(_signature_agent: str) -> StaticKeyResolver:
    """The key resolver a server face verifies the suites' agent with, whatever directory
    the request names."""
    return StaticKeyResolver({AGENT_KEYID: AGENT_PUBLIC})


def client_config(**overrides: Any) -> ClientConfig:
    """The configuration of a client whose home Exchange is https://exchange.test, signing
    as the suites' agent, with ``overrides`` applied."""
    base: dict[str, Any] = {
        "base_url": "https://exchange.test",
        "requester": REQUESTER,
        "signer": agent_signer(),
    }
    base.update(overrides)
    return ClientConfig(**base)


class FixedEndpoint:
    """An endpoint resolver that answers ``endpoint`` for every host."""

    def __init__(self, endpoint: str = "https://exchange.test") -> None:
        self._endpoint = endpoint

    def resolve_endpoint(self, _host: str) -> str:
        return self._endpoint


class HostEndpoint:
    """An endpoint resolver that answers ``template`` with the host put in, as
    ``template.format(host=host)``."""

    def __init__(self, template: str) -> None:
        self._template = template

    def resolve_endpoint(self, host: str) -> str:
        return self._template.format(host=host)


class Requirements:
    """A requirements reader that answers a fixed set of requirements, or raises, and
    counts its calls."""

    def __init__(self, reqs: RegistrationRequirements | Exception) -> None:
        self._reqs = reqs
        self.calls = 0

    def resolve_registration_requirements(self, _exchange: str) -> RegistrationRequirements:
        self.calls += 1
        if isinstance(self._reqs, Exception):
            raise self._reqs
        return self._reqs


def account_config(reqs: Any = None, **overrides: Any) -> ClientConfig:
    """:func:`client_config` for the account verbs: the offer-derived leg resolves to
    https://exchange.test, and the Exchange publishes ``reqs`` (by default, a reader of
    nothing published)."""
    return client_config(
        endpoint_resolver=FixedEndpoint(),
        registration_requirements=reqs
        if reqs is not None
        else Requirements(RegistrationRequirements()),
        **overrides,
    )


def broker_config(**overrides: Any) -> ClientConfig:
    """:func:`client_config` for the Broker at https://broker.test."""
    return client_config(**{"base_url": "https://broker.test", **overrides})


def _signed_by(
    seed: bytes, offer_id: str, exchange: str, **extra: Any
) -> tuple[dict[str, Any], bytes]:
    """An offer signed with the key ``seed`` derives, with any ``extra`` members inside the
    signature, plus that key's raw public half."""
    offer: dict[str, Any] = {
        "offer_id": offer_id,
        "exchange": exchange,
        "expires_at": "2099-01-01T00:00:00Z",
        **extra,
    }
    signature, algorithm = sign_offer_jcs(seed=seed, offer=offer)
    public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    return {**offer, "signature": signature, "signature_algorithm": algorithm}, public


def signed_offer(
    exchange: str = "exchange.test", offer_id: str = "offer-1", **extra: Any
) -> tuple[dict[str, Any], bytes]:
    """A signed offer, with any ``extra`` members inside the signature, plus the raw public
    key that verifies it."""
    return _signed_by(bytes([7]) * 32, offer_id, exchange, **extra)


def offer_verifier(public: bytes, exchange: str = "exchange.test") -> Verifier:
    """A strict verifier that resolves ``exchange``'s offer key to ``public``."""
    return Verifier(
        mode=Mode.STRICT,
        resolver=StaticOfferKeyResolver({exchange: public}),
        now=lambda: NOW,
    )


def verified_offer(public: bytes, offer: dict[str, Any]) -> Any:
    """``offer`` verified by :func:`offer_verifier` for the Exchange it names, which must accept
    it."""
    result = offer_verifier(public, offer["exchange"]).sort([offer])
    assert result.verified, result.rejected[0].reason if result.rejected else "no offer"
    return result.verified[0]


def unchecked_offer(offer: dict[str, Any]) -> Any:
    """``offer`` as a verifier with verification off (``Mode.OFF``) surfaces it, checking
    nothing: the way an offer that bypassed the strict checks reaches a client."""
    off = Verifier(mode=Mode.OFF, resolver=StaticOfferKeyResolver({}), now=lambda: NOW)
    return off.sort([offer]).verified[0]


def exchange_offer(offer_id: str, exchange: str) -> Any:
    """An offer issued by ``exchange``, signed by that Exchange's own key and verified the
    way a client that resolved that key would."""
    offer, public = _signed_by(bytes([len(exchange)]) * 32, offer_id, exchange)
    return verified_offer(public, offer)


#: The query :func:`discover_fails` sends when the test names none.
DISCOVER_QUERY = {"exchange": "exchange.test", "uris": ["https://site.test/a"]}


def discover_fails(
    face: Face, recorder: Recorder, query: dict[str, Any] | None = None, **config: Any
) -> CallError:
    """Run one discover on ``face`` against ``recorder``'s answer, with ``config`` applied
    to :func:`client_config`, and return the CallError it must raise."""
    client = face.client(client_config(**config), recorder)
    with pytest.raises(CallError) as caught:
        face.run(client.discover(dict(DISCOVER_QUERY) if query is None else query))
    return caught.value
