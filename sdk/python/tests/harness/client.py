"""What a client test builds its client from and drives it with."""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Generic, Protocol, TypeVar
from urllib.parse import urlsplit

import httpx
import pytest

import fora_sdk.client as async_client
import fora_sdk.sync as sync_client
from fora_sdk.client import CallError, ClientConfig
from fora_sdk.core import (
    Mode,
    OfferKeyResolver,
    StaticOfferKeyResolver,
    VerifiedOffer,
    Verifier,
    sign_offer_jcs,
)
from fora_sdk.keyresolver import StaticKeyResolver
from fora_sdk.resolvers import (
    RegistrationRequirements,
    WellKnownEndpointResolver,
    WellKnownRequirementsReader,
    create_wba_offer_directory_fetch,
    read_manifest,
    read_wba_directory,
)
from fora_sdk.signing_transport import SigningTransport
from fora_sdk.wire import WellKnownManifestVersion

from .loopback import CountingServer, serve_responder
from .origin import TestKey, make_key, manifest_json

if TYPE_CHECKING:
    import ssl

    from wire.models import WBAFile

    from fora_sdk.resolvers import DirectoryFetch

#: The Exchange a client is configured for: its host, and its URL.
EXCHANGE_HOST = "exchange.test"
EXCHANGE_URL = f"https://{EXCHANGE_HOST}"
#: ``EXCHANGE_HOST`` with a path: not a bare host, so an exchange field refuses it.
EXCHANGE_WITH_PATH = f"{EXCHANGE_HOST}/path"
#: Two other Exchanges, for a request that a broker splits across Exchanges.
EXCHANGE_A = "exchange-a.test"
EXCHANGE_B = "exchange-b.test"
#: The Exchange's admin endpoint an AdminClient is configured for.
ADMIN_URL = f"https://admin.{EXCHANGE_HOST}"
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

    def resolver(self) -> StaticKeyResolver:
        """A key resolver that finds this agent's public key under ``keyid``, in any
        directory."""
        return StaticKeyResolver({self.keyid: self.key.raw_pub})


#: The agent the tests sign as.
AGENT = Agent(seed=bytes(range(32)), keyid="agent.v1", directory="https://agent.test")
#: The requester a client sends as: the agent, named by its directory's host. Its keys are
#: in the model's field order, so a message carrying it renders as its model does.
REQUESTER = {
    "domain": urlsplit(AGENT.directory).netloc,
    "id": "agent-1",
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
    """A config for ``EXCHANGE_URL`` that sends as ``REQUESTER`` and signs as ``AGENT``;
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


def admin_config(**overrides: Any) -> ClientConfig:
    """``agent_config`` for ``ADMIN_URL``."""
    return agent_config(**{"base_url": ADMIN_URL, **overrides})


def account_config(reqs: Any = None, **overrides: Any) -> ClientConfig:
    """``agent_config`` for the verbs routed by their request's ``exchange``: every
    exchange resolves to ``EXCHANGE_URL``, and the registration requirements are ``reqs``,
    by default none. ``overrides`` replace any of its fields."""
    routed: dict[str, Any] = {
        "endpoint_resolver": FixedEndpoint(EXCHANGE_URL),
        "registration_requirements": reqs if reqs is not None else FixedRequirements(),
    }
    return agent_config(**{**routed, **overrides})


def signed_offer(
    exchange: str = EXCHANGE_HOST,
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
    public: bytes | None = None,
    exchange: str = EXCHANGE_HOST,
    mode: Mode = Mode.STRICT,
    *,
    resolver: OfferKeyResolver | None = None,
    now: int = OFFER_NOW,
) -> Verifier:
    """A verifier in ``mode`` at ``now`` that reads offer keys from ``resolver``, or else
    resolves ``public``, when given, as ``exchange``'s offer key."""
    if resolver is None:
        resolver = StaticOfferKeyResolver({exchange: public} if public is not None else {})
    return Verifier(mode=mode, resolver=resolver, now=lambda: now)


def verified_offer(
    offer: dict[str, Any], public: bytes | None = None, mode: Mode = Mode.STRICT
) -> VerifiedOffer:
    """``offer`` as ``offer_verifier`` in ``mode`` accepts it under ``public``; fails the
    test when it does not."""
    result = offer_verifier(public, str(offer.get("exchange", "")), mode).sort([offer])
    assert result.verified, result.rejected[0].reason if result.rejected else "no offer"
    return result.verified[0]


def unaddressed_offer() -> VerifiedOffer:
    """A signed offer that names no Exchange, as a verifier with verification off accepts
    it: no wire-valid offer has this shape."""
    return verified_offer(signed_offer(exchange="")[0], mode=Mode.OFF)


def issued_offer(exchange: str, offer_id: str) -> tuple[VerifiedOffer, bytes]:
    """An offer ``offer_id`` issued by ``exchange`` and verified, with the raw public key
    that signed it: ``exchange``'s own offer key, seeded from the SHA-256 of its name, so
    two Exchanges get two keys."""
    offer, public = signed_offer(
        exchange, offer_id, seed=hashlib.sha256(exchange.encode()).digest()
    )
    return verified_offer(offer, public), public


#: What an answerer records of each request it answers.
Seen = TypeVar("Seen")


class Transports(Protocol):
    """The httpx clients a client face is built over: ``sync()`` for the sync face,
    ``async_()`` for the async one. An :class:`Answerer` is one; ``loopback.LOOPBACK``, the
    loopback clients, is another."""

    def sync(self) -> httpx.Client: ...

    def async_(self) -> httpx.AsyncClient: ...


class Answerer(Generic[Seen]):
    """Requests answered by ``_respond``: in process, as a client of either face, or on a
    loopback server. ``seen`` holds what it recorded of each request, in order."""

    seen: list[Seen]

    def _respond(self, request: httpx.Request) -> httpx.Response:
        raise NotImplementedError

    def sync(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self._respond))

    def async_(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self._respond))

    def serve(self, *, tls: bool = False) -> CountingServer:
        """This answerer on a loopback server, started and stopped as ``loopback.serve``'s."""
        return serve_responder(self._respond, tls=tls)

    def only(self) -> Seen:
        """What this answerer recorded of the single request it received; fails the test
        on any other count."""
        assert len(self.seen) == 1, f"expected exactly one request, saw {len(self.seen)}"
        return self.seen[0]


#: Response header fields: a mapping, or (name, value) pairs in which a name may repeat.
Fields = Mapping[str, str] | Sequence[tuple[str, str]]


class Recorder(Answerer[httpx.Request]):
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


#: Each client class the SDK exports, by name, as its async class and its sync class.
CLIENT_CLASSES: dict[str, tuple[Any, Any]] = {
    name: (getattr(async_client, name), getattr(sync_client, name))
    for name in async_client.__all__
    if name.endswith("Client")
}


class Face:
    """One client face, driven synchronously so both read the same in a test."""

    def __init__(self, name: str, is_async: bool) -> None:
        self.name = name
        self._async = is_async

    def client_class(self, face_class: str) -> Any:
        """This face's class of the client ``face_class``."""
        return CLIENT_CLASSES[face_class][0 if self._async else 1]

    def build(self, face_class: str, config: ClientConfig, answer: Transports | None = None) -> Any:
        """The ``face_class`` client of this face over ``answer``'s client for this face. With
        no ``answer`` the client builds its own default transport."""
        cls = self.client_class(face_class)
        if answer is None:
            return cls(config)
        return cls(config, http=answer.async_() if self._async else answer.sync())

    def client(self, config: ClientConfig, answer: Transports | None = None) -> Any:
        return self.build("Client", config, answer)

    def own(self, face_class: str, config: ClientConfig, verify: ssl.SSLContext | None) -> Any:
        """The ``face_class`` client of this face over the httpx client the SDK builds
        itself, with ``verify`` as its trust parameter."""
        return self.client_class(face_class)(config, verify=verify)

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
        return asyncio.run(call) if self._async else call


FACES = [Face("async", True), Face("sync", False)]
FACE_IDS = [f.name for f in FACES]
ASYNC_FACE, SYNC_FACE = FACES


def fetch_once(fetch: DirectoryFetch, domain: str) -> WBAFile | None:
    """What one call of ``fetch`` for ``domain`` returns, run to completion under
    ``ASYNC_FACE``, typed as the fetch's result."""
    result: WBAFile | None = ASYNC_FACE.run(fetch(domain))
    return result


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
    """An endpoint resolver that answers ``endpoint`` for every host, with ``{host}``
    replaced by the host it was asked for, and records each host it is asked for in
    ``asked``."""

    def __init__(self, endpoint: str) -> None:
        self._endpoint = endpoint
        self.asked: list[str] = []

    def resolve_endpoint(self, host: str) -> str:
        self.asked.append(host)
        return self._endpoint.format(host=host)


def api_subdomain() -> FixedEndpoint:
    """A ``FixedEndpoint`` that answers ``https://api.<host>``."""
    return FixedEndpoint("https://api.{host}")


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


def discover_query() -> dict[str, Any]:
    """A query to ``EXCHANGE_HOST`` about one URI."""
    return {"exchange": EXCHANGE_HOST, "uris": ["https://site.test/a"]}


def discover_fails(
    face: Face, answer: Transports | None, query: object = None, **config: Any
) -> CallError:
    """The CallError ``discover`` of ``query``, by default ``discover_query()``, raises on
    ``face`` over ``answer``, for a client built from ``agent_config(**config)``; fails the
    test when it does not raise one."""
    client = face.client(agent_config(**config), answer)
    return call_fails(lambda: client.discover(discover_query() if query is None else query), face)


def fetch_fails(
    face: Face, answer: Transports | None, url: str = "https://edge.test/doc", **config: Any
) -> CallError:
    """The CallError a delivery ``fetch`` of ``url`` raises on ``face`` over ``answer``, for
    a client built from ``agent_config(**config)``; fails the test when it does not raise one."""
    client = face.client(agent_config(**config), answer)
    return call_fails(lambda: client.fetch(url), face)
