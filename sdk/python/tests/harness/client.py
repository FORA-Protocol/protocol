"""The client faces and classes, the agent they sign as, their config, and a request per verb."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
from wire.models import (
    DiscoveryRequest,
    DisputeRequest,
    GetAccountStatusRequest,
    PushResourcesRequest,
    RefreshCatalogRequest,
    RegisterRequest,
    RemoveResourcesRequest,
    ResourceQuery,
    UsageReport,
)

import fora_sdk.sync as sync_client
from fora_sdk.client import (
    AdminClient,
    BrokerClient,
    CallError,
    CatalogClient,
    Client,
    ClientConfig,
)
from fora_sdk.core import Mode, StaticOfferKeyResolver, VerifiedOffer, Verifier, sign_offer_jcs
from fora_sdk.resolvers import RegistrationRequirements
from fora_sdk.signing_transport import SigningTransport
from fora_sdk.wire import ProtocolVersion, WellKnownManifestVersion

from .loopback import CountingServer, serve_responder
from .origin import TestKey, make_key, manifest_json

#: The Exchange a client is configured for.
EXCHANGE_URL = "https://exchange.test"
#: The Broker a BrokerClient is configured for.
BROKER_URL = "https://broker.test"


@dataclass(frozen=True)
class Agent:
    """An agent's signing seed, the keyid it names, and the directory that publishes its key."""

    seed: bytes
    keyid: str
    directory: str

    @property
    def key(self) -> TestKey:
        """The key ``seed`` derives: its raw public key and thumbprint."""
        return make_key(self.seed, register=False)


#: The agent the tests sign as.
AGENT = Agent(seed=bytes(range(32)), keyid="agent.v1", directory="https://agent.test")
#: The requester a client sends as: the agent, named by its directory's host.
REQUESTER = {
    "id": "agent-1",
    "domain": urlsplit(AGENT.directory).netloc,
    "type": "REQUESTER_TYPE_AGENT",
}

#: The seed every test offer is signed with, and the clock an offer verifier reads.
_OFFER_SEED = bytes([7]) * 32
OFFER_NOW = 1_700_000_000


def agent_signer(
    directory: str = AGENT.directory, cls: type[SigningTransport] = SigningTransport, **options: Any
) -> SigningTransport:
    """A ``cls`` transport that signs as ``AGENT`` from ``directory`` (``""`` names none),
    built with ``options`` beside; a ``keyid`` option replaces ``AGENT.keyid``."""
    return cls(
        **{"signer_seed": AGENT.seed, "keyid": AGENT.keyid, "signature_agent": directory, **options}
    )


def agent_config(**overrides: Any) -> ClientConfig:
    """A config for exchange.test that sends as ``REQUESTER`` and signs as ``AGENT``;
    ``overrides`` replace any of its fields."""
    base: dict[str, Any] = {
        "base_url": EXCHANGE_URL,
        "requester": REQUESTER,
        "signer": agent_signer(),
    }
    base.update(overrides)
    return ClientConfig(**base)


def broker_config(**overrides: Any) -> ClientConfig:
    """``agent_config`` for ``BROKER_URL``."""
    return agent_config(**{"base_url": BROKER_URL, **overrides})


def account_config(reqs: Any = None, **overrides: Any) -> ClientConfig:
    """``agent_config`` for the verbs routed by their request's ``exchange``: every
    exchange resolves to ``EXCHANGE_URL``, and the registration requirements are ``reqs``,
    by default none."""
    return agent_config(
        endpoint_resolver=FixedEndpoint(EXCHANGE_URL),
        registration_requirements=reqs if reqs is not None else FixedRequirements(),
        **overrides,
    )


def signed_offer(
    exchange: str = "exchange.test",
    offer_id: str = "offer-1",
    *,
    seed: bytes = _OFFER_SEED,
    **extra: Any,
) -> tuple[dict[str, Any], bytes]:
    """An offer ``offer_id`` of ``exchange``, signed by ``seed`` with any ``extra`` members
    inside the signature, and the raw public key that verifies it."""
    offer: dict[str, Any] = {
        "offer_id": offer_id,
        "exchange": exchange,
        "expires_at": "2099-01-01T00:00:00Z",
        **extra,
    }
    signature, algorithm = sign_offer_jcs(seed=seed, offer=offer)
    public = make_key(seed, register=False).raw_pub
    return {**offer, "signature": signature, "signature_algorithm": algorithm}, public


def offer_verifier(
    public: bytes | None = None, exchange: str = "exchange.test", mode: Mode = Mode.STRICT
) -> Verifier:
    """A verifier in ``mode`` at ``OFFER_NOW`` that resolves ``public``, when given, as
    ``exchange``'s offer key."""
    keys = {exchange: public} if public is not None else {}
    return Verifier(mode=mode, resolver=StaticOfferKeyResolver(keys), now=lambda: OFFER_NOW)


def verified_offer(offer: dict[str, Any], public: bytes) -> VerifiedOffer:
    """``offer`` as ``offer_verifier`` accepts it under ``public``; fails the test when it
    does not."""
    result = offer_verifier(public, offer["exchange"]).sort([offer])
    assert result.verified, result.rejected[0].reason if result.rejected else "no offer"
    return result.verified[0]


class Answerer:
    """Requests answered by ``_respond``: in process, as a client of either face, or on a
    loopback server."""

    def _respond(self, request: httpx.Request) -> httpx.Response:
        raise NotImplementedError

    def sync(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self._respond))

    def async_(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self._respond))

    def serve(self, *, tls: bool = False) -> CountingServer:
        """This answerer on a loopback server, started and stopped as ``loopback.serve``'s."""
        return serve_responder(self._respond, tls=tls)


#: Response header fields: a mapping, or (name, value) pairs in which a name may repeat.
Fields = Mapping[str, str] | Sequence[tuple[str, str]]


class Recorder(Answerer):
    """Answers one fixed response to every request, and records each request.

    The body is ``answer`` as JSON, beside ``headers``; ``Recorder.raw`` answers raw bytes
    instead.
    """

    def __init__(self, answer: Any, status: int = 200, headers: Fields | None = None) -> None:
        self.answer = answer
        self.status = status
        self.headers: Fields = headers or {}
        self.seen: list[httpx.Request] = []
        self._raw: bytes | None = None

    @classmethod
    def raw(cls, status: int, body: bytes = b"", headers: Fields | None = None) -> Recorder:
        """A Recorder that answers ``status`` with exactly ``body`` and ``headers``."""
        recorder = cls(None, status, headers)
        recorder._raw = body
        return recorder

    def _respond(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        if self._raw is not None:
            return httpx.Response(self.status, content=self._raw, headers=self.headers)
        return httpx.Response(self.status, json=self.answer, headers=self.headers)

    @property
    def urls(self) -> list[str]:
        """The URL of every request handed to this transport, in order."""
        return [str(request.url) for request in self.seen]

    def body(self, index: int = 0) -> dict[str, Any]:
        body: dict[str, Any] = json.loads(self.seen[index].content)
        return body


#: Each client class by name, as its async class and its sync class.
CLIENT_CLASSES: dict[str, tuple[Any, Any]] = {
    "Client": (Client, sync_client.Client),
    "BrokerClient": (BrokerClient, sync_client.BrokerClient),
    "CatalogClient": (CatalogClient, sync_client.CatalogClient),
    "AdminClient": (AdminClient, sync_client.AdminClient),
}


class Face:
    """One client face, driven synchronously so both read the same in a test."""

    def __init__(self, name: str, is_async: bool) -> None:
        self.name = name
        self._async = is_async

    def build(self, face_class: str, config: ClientConfig, answer: Answerer | None = None) -> Any:
        """The ``face_class`` client of this face over ``answer``. With no ``answer`` the
        client builds its own default transport."""
        cls = CLIENT_CLASSES[face_class][0 if self._async else 1]
        if answer is None:
            return cls(config)
        return cls(config, http=answer.async_() if self._async else answer.sync())

    def client(self, config: ClientConfig, answer: Answerer | None = None) -> Any:
        return self.build("Client", config, answer)

    def run(self, call: Any) -> Any:
        return asyncio.run(call) if self._async else call


FACES = [Face("async", True), Face("sync", False)]
FACE_IDS = [f.name for f in FACES]


def sample_push() -> dict[str, Any]:
    """A PushResources message listing one free resource."""
    return {
        "exchange": "exchange.test",
        "tenant_id": "tenant-1",
        "entries": [
            {
                "domain": "publisher.test",
                "path": "/x",
                "terms": [
                    {
                        "semantics": "TERM_SEMANTICS_ENUMERATED",
                        "pricing": {"model": "PRICING_MODEL_FREE", "rate": "0"},
                    }
                ],
            }
        ],
    }


def manifest_answer(body: str) -> Recorder:
    """A Recorder that answers every request with the manifest document ``body``."""
    return Recorder.raw(200, body.encode(), {"content-type": "application/json"})


def manifest_client(
    endpoint: str | None = None, *, ver: str | None = WellKnownManifestVersion
) -> httpx.Client:
    """A client whose every request is answered with the manifest ``manifest_json``
    renders for ``endpoint`` and ``ver``."""
    return manifest_answer(manifest_json(endpoint, ver=ver)).sync()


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


def call_fails(call: Callable[[], object], face: Face | None = None) -> CallError:
    """The CallError ``call()`` raises, run on ``face`` when one is given; fails the test
    when it raises none. ``call`` is a thunk, so a sync face's call runs inside the check."""
    with pytest.raises(CallError) as caught:
        if face is None:
            call()
        else:
            face.run(call())
    return caught.value


#: The query discover_fails sends when it is given none.
_DISCOVER_QUERY = {"exchange": "exchange.test", "uris": ["https://site.test/a"]}


def discover_fails(face: Face, answer: Answerer, query: object = None, **config: Any) -> CallError:
    """The CallError ``discover`` raises on ``face`` over ``answer``, for a client built
    from ``agent_config(**config)``; fails the test when it does not raise one."""
    client = face.client(agent_config(**config), answer)
    return call_fails(
        lambda: client.discover(dict(_DISCOVER_QUERY) if query is None else query), face
    )


def fetch_fails(
    face: Face, answer: Answerer | None, url: str = "https://edge.test/doc", **config: Any
) -> CallError:
    """The CallError a delivery ``fetch`` of ``url`` raises on ``face`` over ``answer``, for
    a client built from ``agent_config(**config)``; fails the test when it does not raise one."""
    client = face.client(agent_config(**config), answer)
    return call_fails(lambda: client.fetch(url), face)


#: The verbs of the three client classes that take a VerifiedOffer or a URL instead of a
#: request message, and why.
NO_MESSAGE_VERBS = {
    "execute": "takes a VerifiedOffer and builds the TransactionRequest itself",
    "fetch": "takes a signed delivery URL",
}


@dataclass(frozen=True)
class VerbCase:
    """One verb, the client class that carries it, its request model, and a message.

    The message is written in the model's field order, which is the order the generated
    model renders in, so the dict and the model can be compared byte for byte. Each one
    leaves at least one optional field unset, so a conversion that emitted declared
    defaults would put a member on the wire the dict never had.
    """

    verb: str
    face_class: str
    model: Any
    message: dict[str, Any]


#: A terms digest of the form an Exchange publishes.
TERMS_DIGEST = "sha256:" + "ab" * 32
# A query and a discovery name their requester: the message is required. Its keys are
# in the order the model renders them, so the dict and the model send the same bytes.
_MODEL_ORDER_REQUESTER = {k: REQUESTER[k] for k in ("domain", "id", "type")}
#: One case per verb of the three client classes that takes a request message.
VERB_CASES = [
    VerbCase(
        "discover",
        "Client",
        ResourceQuery,
        {
            "exchange": "exchange.test",
            "requester": _MODEL_ORDER_REQUESTER,
            "uris": ["https://site.test/a"],
        },
    ),
    VerbCase(
        "discover",
        "Client",
        ResourceQuery,
        {
            "exchange": "exchange.test",
            "requester": _MODEL_ORDER_REQUESTER,
            "uris": ["https://site.test/a"],
            "ver": "9.9",
        },
    ),
    VerbCase(
        "resolve",
        "BrokerClient",
        DiscoveryRequest,
        {"query": "jazz", "requester": _MODEL_ORDER_REQUESTER, "uris": ["https://site.test/a"]},
    ),
    VerbCase(
        "report_usage",
        "Client",
        UsageReport,
        {
            "billing_id": "bill-1",
            "exchange": "exchange.test",
            "idempotency_key": "idem-1",
            "transaction_id": "t-1",
        },
    ),
    VerbCase(
        "dispute",
        "Client",
        DisputeRequest,
        {
            "description": "never arrived",
            "exchange": "exchange.test",
            "idempotency_key": "idem-2",
            "reason": "DISPUTE_REASON_DELIVERY_FAILED",
            "report_id": "r-1",
            "transaction_id": "t-1",
        },
    ),
    VerbCase(
        "register",
        "Client",
        RegisterRequest,
        {
            "exchange": "exchange.test",
            "registration_data": {"legal_entity": "Acme"},
            "terms_digest": TERMS_DIGEST,
        },
    ),
    VerbCase(
        "get_account_status", "Client", GetAccountStatusRequest, {"exchange": "exchange.test"}
    ),
    VerbCase(
        "push_resources",
        "CatalogClient",
        PushResourcesRequest,
        {
            "entries": [
                {
                    "domain": "publisher.test",
                    "path": "/x",
                    "terms": [
                        {
                            "pricing": {"model": "PRICING_MODEL_FREE", "rate": "0"},
                            "semantics": "TERM_SEMANTICS_ENUMERATED",
                        }
                    ],
                }
            ],
            "exchange": "exchange.test",
            "tenant_id": "tenant-1",
        },
    ),
    VerbCase(
        "remove_resources",
        "CatalogClient",
        RemoveResourcesRequest,
        {"exchange": "exchange.test", "paths": ["/x"]},
    ),
    VerbCase(
        "refresh_catalog", "CatalogClient", RefreshCatalogRequest, {"exchange": "exchange.test"}
    ),
]


def verb_answer() -> dict[str, Any]:
    """One body every verb's response model accepts: unknown members are ignored."""
    return {
        "ver": ProtocolVersion,
        "exchange": "exchange.test",
        "billing_ref": "acct-1",
        "report_id": "r-1",
    }
