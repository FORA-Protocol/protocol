"""The client faces, the agent a client signs as, and what a client is configured with."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx

import fora_sdk.sync as sync_client
from fora_sdk.client import BrokerClient, CatalogClient, Client, ClientConfig
from fora_sdk.core import Mode, StaticOfferKeyResolver, VerifiedOffer, Verifier, sign_offer_jcs
from fora_sdk.resolvers import RegistrationRequirements
from fora_sdk.signing_transport import SigningTransport
from fora_sdk.wire import WellKnownManifestVersion

from .origin import manifest_json
from .replay import ed25519_identity

#: The requester a client sends as.
REQUESTER = {"id": "agent-1", "domain": "agent.test", "type": "REQUESTER_TYPE_AGENT"}
#: The agent's signing seed, the keyid and directory it signs under, and its public key.
AGENT_SEED = bytes(range(32))
AGENT_KEYID = "agent.v1"
AGENT_DIRECTORY = "https://agent.test"
AGENT_PUBLIC = ed25519_identity(AGENT_SEED)[1]

#: The seed every test offer is signed with, and the clock its strict verifier reads.
_OFFER_SEED = bytes([7]) * 32
_NOW = 1_700_000_000


def agent_config(**overrides: Any) -> ClientConfig:
    """A config for exchange.test that sends as ``REQUESTER`` and signs as the agent;
    ``overrides`` replace any of its fields."""
    base: dict[str, Any] = {
        "base_url": "https://exchange.test",
        "requester": REQUESTER,
        "signer": SigningTransport(
            signer_seed=AGENT_SEED, keyid=AGENT_KEYID, signature_agent=AGENT_DIRECTORY
        ),
    }
    base.update(overrides)
    return ClientConfig(**base)


def signed_offer(
    exchange: str = "exchange.test", offer_id: str = "offer-1", **extra: Any
) -> tuple[dict[str, Any], bytes]:
    """An offer ``offer_id`` of ``exchange``, with any ``extra`` members inside the
    signature, and the raw public key that verifies it."""
    offer: dict[str, Any] = {
        "offer_id": offer_id,
        "exchange": exchange,
        "expires_at": "2099-01-01T00:00:00Z",
        **extra,
    }
    signature, algorithm = sign_offer_jcs(seed=_OFFER_SEED, offer=offer)
    public = ed25519_identity(_OFFER_SEED)[1]
    return {**offer, "signature": signature, "signature_algorithm": algorithm}, public


def offer_verifier(public: bytes, exchange: str = "exchange.test") -> Verifier:
    """A strict verifier that resolves ``public`` as ``exchange``'s offer key."""
    return Verifier(
        mode=Mode.STRICT, resolver=StaticOfferKeyResolver({exchange: public}), now=lambda: _NOW
    )


def verified_offer(offer: dict[str, Any], public: bytes) -> VerifiedOffer:
    """``offer`` as ``offer_verifier`` accepts it under ``public``; fails the test when it
    does not."""
    result = offer_verifier(public, offer["exchange"]).sort([offer])
    assert result.verified, result.rejected[0].reason if result.rejected else "no offer"
    return result.verified[0]


class Answerer:
    """An httpx transport answered by ``_respond``, as a client of either face."""

    def _respond(self, request: httpx.Request) -> httpx.Response:
        raise NotImplementedError

    def sync(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self._respond))

    def async_(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self._respond))


class Recorder(Answerer):
    """An httpx transport that records what it was handed and answers a fixed body.

    The body is ``answer`` as JSON; ``Recorder.raw`` answers raw bytes and headers instead.
    """

    def __init__(self, answer: Any, status: int = 200) -> None:
        self.answer = answer
        self.status = status
        self.seen: list[httpx.Request] = []
        self._raw: tuple[bytes, dict[str, str]] | None = None

    @classmethod
    def raw(cls, status: int, body: bytes = b"", headers: dict[str, str] | None = None) -> Recorder:
        """A Recorder that answers ``status`` with exactly ``body`` and ``headers``."""
        recorder = cls(None, status)
        recorder._raw = (body, headers or {})
        return recorder

    def _respond(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        if self._raw is not None:
            return httpx.Response(self.status, content=self._raw[0], headers=self._raw[1])
        return httpx.Response(self.status, json=self.answer)

    @property
    def urls(self) -> list[str]:
        """The URL of every request handed to this transport, in order."""
        return [str(request.url) for request in self.seen]

    def body(self, index: int = 0) -> dict[str, Any]:
        body: dict[str, Any] = json.loads(self.seen[index].content)
        return body


class Face:
    """One client face, driven synchronously so both read the same in a test."""

    def __init__(self, name: str, is_async: bool) -> None:
        self.name = name
        self._async = is_async

    def client(
        self, config: ClientConfig, answer: Answerer | httpx.MockTransport | None = None
    ) -> Any:
        """The client of this face over ``answer``: an Answerer, or any httpx transport.
        With no ``answer`` the client builds its own default transport."""
        if answer is None:
            return Client(config) if self._async else sync_client.Client(config)
        if self._async:
            return Client(config, http=self._async_http(answer))
        return sync_client.Client(config, http=self._sync_http(answer))

    def broker(self, config: ClientConfig, answer: Answerer | httpx.MockTransport) -> Any:
        """The Broker client of this face over ``answer``."""
        if self._async:
            return BrokerClient(config, http=self._async_http(answer))
        return sync_client.BrokerClient(config, http=self._sync_http(answer))

    def catalog(self, config: ClientConfig, answer: Answerer | httpx.MockTransport) -> Any:
        """The Catalog client of this face over ``answer``."""
        if self._async:
            return CatalogClient(config, http=self._async_http(answer))
        return sync_client.CatalogClient(config, http=self._sync_http(answer))

    @staticmethod
    def _async_http(answer: Answerer | httpx.MockTransport) -> httpx.AsyncClient:
        if isinstance(answer, httpx.MockTransport):
            return httpx.AsyncClient(transport=answer)
        return answer.async_()

    @staticmethod
    def _sync_http(answer: Answerer | httpx.MockTransport) -> httpx.Client:
        if isinstance(answer, httpx.MockTransport):
            return httpx.Client(transport=answer)
        return answer.sync()

    def run(self, call: Any) -> Any:
        return asyncio.run(call) if self._async else call


FACES = [Face("async", True), Face("sync", False)]
FACE_IDS = [f.name for f in FACES]


def manifest_client(
    endpoint: str | None = None, *, ver: str | None = WellKnownManifestVersion
) -> httpx.Client:
    """A client whose every request is answered with the manifest ``manifest_json``
    renders for ``endpoint`` and ``ver``."""
    body = manifest_json(endpoint, ver=ver).encode()
    return Recorder.raw(200, body, {"content-type": "application/json"}).sync()


class FixedEndpoint:
    """An endpoint resolver that answers ``endpoint`` for every host."""

    def __init__(self, endpoint: str) -> None:
        self._endpoint = endpoint

    def resolve_endpoint(self, host: str) -> str:
        del host  # the test decides the endpoint
        return self._endpoint


class ApiSubdomain:
    """An endpoint resolver that answers ``https://api.<host>``."""

    def resolve_endpoint(self, host: str) -> str:
        return f"https://api.{host}"


class FixedRequirements:
    """A requirements reader that answers ``reqs``, or raises it, and counts its calls.

    With no argument it answers an Exchange that publishes neither a terms digest nor a
    registration schema.
    """

    def __init__(self, reqs: RegistrationRequirements | Exception | None = None) -> None:
        self._reqs = RegistrationRequirements() if reqs is None else reqs
        self.calls = 0

    def resolve_registration_requirements(self, exchange: str) -> RegistrationRequirements:
        del exchange  # the test decides the requirements
        self.calls += 1
        if isinstance(self._reqs, Exception):
            raise self._reqs
        return self._reqs
