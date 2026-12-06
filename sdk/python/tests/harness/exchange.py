"""Signed offers, and the ``Exchange`` peer that signs what it answers and verifies what an
agent sends."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from fora_sdk.core import (
    OfferKeyResolver,
    StaticOfferKeyResolver,
    VerifiedOffer,
    Verifier,
    sign_offer_jcs,
)
from fora_sdk.pop import verify_agent_binding
from fora_sdk.resolvers import WBA_DIRECTORY_PATH
from fora_sdk.signedurl import sign_ed25519_signed_url, verify_ed25519_signed_url
from fora_sdk.wire import ProtocolVersion, WellKnownPath

from .answers import Answer
from .keys import KeyPair, key_named
from .origin import manifest, rfc3339, signed_directory, wba_directory, wba_jwk
from .peers import Peer, server_verdict, unauthenticated
from .replay import MemoryReplayStore

if TYPE_CHECKING:
    from .agent import Agent
    from .answers import Request

#: The Exchange a test addresses by name, in a message field: a bare host.
EXCHANGE_HOST = "exchange.fora.test"
#: ``EXCHANGE_HOST`` with a path: not a bare host, so an exchange field refuses it.
EXCHANGE_WITH_PATH = f"{EXCHANGE_HOST}/path"
#: ``EXCHANGE_HOST`` as the https origin a caller writes it in.
EXCHANGE_URL = f"https://{EXCHANGE_HOST}"
#: Two other Exchanges, for a request that a broker splits across Exchanges.
EXCHANGE_A = "exchange-a.fora.test"
EXCHANGE_B = "exchange-b.fora.test"

DISCOVER_PATH = "/fora.v1.ExchangeService/DiscoverResources"
EXECUTE_PATH = "/fora.v1.ExchangeService/ExecuteTransaction"
REPORT_PATH = "/fora.v1.ExchangeService/ReportUsage"
CONTENT_PATH = "/content/asset-1"
#: The URLs of the two verbs a test signs a request for, and the body of an execute.
DISCOVER_URL = f"{EXCHANGE_URL}{DISCOVER_PATH}"
EXECUTE_URL = f"{EXCHANGE_URL}{EXECUTE_PATH}"
EXECUTE_BODY = b'{"idempotency_key":"idem-1"}'

#: The clock an offer verifier reads when a test gives none.
OFFER_NOW = 1_700_000_000

#: How far the published key window and the delivery URL's expiry sit from now. Every
#: clock in the Exchange is the REAL one: nothing injects a clock into the example under
#: test, so the windows are generous enough that a slow run cannot cross them.
_SLACK = timedelta(minutes=30)


def signed_offer(
    exchange: str = EXCHANGE_HOST,
    offer_id: str = "offer-1",
    *,
    key: KeyPair | None = None,
    **extra: Any,
) -> tuple[dict[str, Any], bytes]:
    """An offer ``offer_id`` of ``exchange``, signed by ``key`` (by default the key of the
    cast name ``offer``) with any ``extra`` members inside the signature, and the raw public
    key that verifies it."""
    signer = key if key is not None else key_named("offer")
    offer: dict[str, Any] = {
        "offer_id": offer_id,
        "exchange": exchange,
        "expires_at": "2099-01-01T00:00:00Z",
        **extra,
    }
    signature, algorithm = sign_offer_jcs(seed=signer.seed, offer=offer)
    return {**offer, "signature": signature, "signature_algorithm": algorithm}, signer.public


def offer_verifier(
    public: bytes | None = None,
    exchange: str = EXCHANGE_HOST,
    *,
    resolver: OfferKeyResolver | None = None,
    now: int = OFFER_NOW,
) -> Verifier:
    """A verifier at ``now`` that reads offer keys from ``resolver``, or else
    resolves ``public``, when given, as ``exchange``'s offer key."""
    if resolver is None:
        resolver = StaticOfferKeyResolver({exchange: public} if public is not None else {})
    return Verifier(resolver=resolver, now=lambda: now)


def verified_offer(
    offer: dict[str, Any],
    public: bytes | None = None,
    *,
    resolver: OfferKeyResolver | None = None,
) -> VerifiedOffer:
    """``offer`` as ``offer_verifier`` accepts it under ``public``, or reading its
    key from ``resolver``; fails the test when it does not."""
    verifier = offer_verifier(public, str(offer.get("exchange", "")), resolver=resolver)
    result = verifier.sort([offer])
    assert result.verified, result.rejected[0].reason if result.rejected else "no offer"
    return result.verified[0]


def unaddressed_offer() -> VerifiedOffer:
    """A signed offer that names no Exchange, as a verifier whose resolver answers for the
    empty exchange accepts it: no wire-valid offer has this shape."""
    return verified_offer(*signed_offer(exchange=""))


@dataclass(frozen=True)
class IssuedOffer:
    """An offer an Exchange issued: the wire offer, its verified form, and the public key
    that signed it."""

    offer: dict[str, Any]
    verified: VerifiedOffer
    public_key: bytes


def issue(cast: str, offer_id: str) -> IssuedOffer:
    """An offer issued by the cast member ``cast`` and verified, signed with that member's
    own key, so two Exchanges never share one."""
    key = key_named(cast)
    offer, public = signed_offer(f"{cast}.fora.test", offer_id, key=key)
    return IssuedOffer(offer, verified_offer(offer, public), public)


class _AgentResolver:
    """The key resolver of an Exchange's RPC verification: it resolves the keyid of the one
    agent it trusts, and only in the one directory it was told to trust."""

    def __init__(self, agent: Agent, directory: str) -> None:
        self.agent = agent
        self.directory = directory

    def resolve(self, keyid: str | None, directory: str) -> bytes | None:
        """The agent's key for ``keyid`` in ``directory``, or ``None``.

        A real Exchange fetches the key directory at that origin and selects the key whose
        RFC 7638 thumbprint matches the keyid. Any other directory resolves nothing: an
        agent that names no directory, or one that does not publish its key, has no key an
        Exchange can find, and the reference Exchange answers 401."""
        if directory != self.directory or keyid != self.agent.keys.thumbprint:
            return None
        return self.agent.keys.public


class Exchange(Peer):
    """A peer with the discover, execute, report and content routes of the SDK's exchange
    service, signing under the keys of its cast name and verifying every RPC with the
    agent it trusts. ``seen`` holds the path and decoded body of each RPC that verified."""

    def __init__(self, cast: str, agent: Agent) -> None:
        super().__init__(cast)
        self.agent = agent
        self.content = b"the licensed bytes"
        #: Corrupt the offer signature.
        self.tamper_offer = False
        #: Whether the WBA directory is served; off makes it a 404.
        self.serve_directory = True
        self.seen: list[tuple[str, dict[str, Any]]] = []
        self._replay = MemoryReplayStore()
        self.trust_directory(agent.directory_url)
        self._offer_key = key_named(f"{cast}-offer")
        self._delivery_key = key_named(f"{cast}-delivery")
        self.route(WBA_DIRECTORY_PATH, self._directory)
        self.route(WellKnownPath, lambda _r: Answer.json(manifest(endpoint=self.url)))
        self.route(CONTENT_PATH, self._deliver)
        self.route(DISCOVER_PATH, self._rpc(self._discover))
        self.route(EXECUTE_PATH, self._rpc(self._execute))
        self.route(
            REPORT_PATH, self._rpc(lambda _b: {"ver": ProtocolVersion, "report_id": "report-1"})
        )

    def trust_directory(self, directory: str) -> None:
        """Resolve the agent's key only for a signature whose Signature-Agent is ``directory``."""
        self._resolver = _AgentResolver(self.agent, directory)

    def offer(self, offer_id: str = "offer-1") -> IssuedOffer:
        """An offer of this Exchange, signed under its offer key, verified, with the key."""
        offer, public = signed_offer(self.host, offer_id, key=self._offer_key)
        return IssuedOffer(offer, verified_offer(offer, public), public)

    def _directory(self, request: Request) -> Answer:
        if not self.serve_directory:
            return Answer.bytes(status=404, headers={"content-type": "application/json"})
        now = datetime.now(UTC)
        spare = key_named(f"{self.cast}-inactive")  # a second, inactive key: selection is real
        document = wba_directory(
            [
                wba_jwk(spare.x, now - 2 * _SLACK, now - _SLACK),
                wba_jwk(self._offer_key.x, now - _SLACK, now + _SLACK),
                # The delivery-URL key. A URL names it by thumbprint in kid, and a client
                # verifying a delivery resolves it from this same directory.
                wba_jwk(self._delivery_key.x, now - _SLACK, now + _SLACK),
            ]
        )
        return signed_directory(document)(request)

    def _rpc(self, build: Any) -> Any:
        def handle(request: Request) -> Answer:
            verdict = server_verdict(
                request.method,
                request.url,
                request.body,
                dict(request.headers),
                (self._resolver, self._replay),
            )
            request.verdict = verdict
            if not verdict.valid:
                # The reference Exchange answers 401 here, and the SDK's own WithSignatureAgent
                # doc predicts the symptom: "a 401 from a healthy Exchange" for a client that
                # never named its directory.
                return Answer.json(unauthenticated(verdict.reason), status=401)
            try:
                body = json.loads(request.body or b"{}")
            except ValueError:
                return Answer.json(
                    {"code": "invalid_argument", "message": "body is not JSON"}, status=400
                )
            self.seen.append((request.path, body))
            return Answer.json(build(body))

        return handle

    def _discover(self, body: dict[str, Any]) -> dict[str, Any]:
        uri = (body.get("uris") or ["https://publisher.example/article"])[0]
        # The offer goes out in wire form, signed over its canonical form, as a real
        # Exchange signs it: the client verifies the signature over the canonical
        # projection of what it received. An Offer names its resource by
        # `identity.canonical_url` (`uri` belongs to the OfferGroup below), and must state
        # its mutability explicitly.
        offer, _ = signed_offer(
            self.host,
            "offer-1",
            key=self._offer_key,
            identity={"canonical_url": uri, "resource_mutability": "RESOURCE_MUTABILITY_STATIC"},
            expires_at=rfc3339(datetime.now(UTC) + _SLACK),
        )
        if self.tamper_offer:
            offer["signature"] = _flip_one_nibble(offer["signature"])
        return {
            "ver": ProtocolVersion,
            "exchange": self.host,
            "offer_groups": [{"uri": uri, "offers": [offer]}],
        }

    def _execute(self, _body: dict[str, Any]) -> dict[str, Any]:
        signed = sign_ed25519_signed_url(
            self.url + CONTENT_PATH,
            seed=self._delivery_key.seed,
            kid=self._delivery_key.thumbprint,
            agent_id=self.agent.keys.thumbprint,
            exp=int(time.time() + _SLACK.total_seconds()),
        )
        return {
            "ver": ProtocolVersion,
            "agent_identity_hash": self.agent.keys.thumbprint,
            "items": [
                {
                    "offer_id": "offer-1",
                    "transaction_id": "tx-1",
                    "billing_id": "bill-1",
                    "retrieval_endpoint": signed,
                    "expires_at": rfc3339(datetime.now(UTC) + _SLACK),
                }
            ],
        }

    def _deliver(self, request: Request) -> Answer:
        """The delivery edge: verify the signed URL, then the proof of possession.

        Both halves run, because each answers a different question. The signed URL proves
        the Exchange authorised this fetch; the proof proves the fetcher holds the key the
        URL was bound to. An edge checking only the first serves content to whoever copied
        the link. A refusal is ``{"error": ..., "reason": ...}`` with the SHORT token the
        checkers emit, the edge's own vocabulary, which ``fora_sdk.client.content`` maps onto
        the protocol's RetrievalAuthFailureReason."""
        now = int(time.time())
        verdict = verify_ed25519_signed_url(
            request.url, now=now, resolve_key=lambda _kid: self._delivery_key.public
        )
        if not verdict.valid or verdict.expired:
            return _refusal(verdict.reason or "signature_mismatch")
        proof = verify_agent_binding(
            method="GET",
            url=request.url,
            headers=dict(request.headers),
            agent_id=verdict.agent_id or "",
            now=now,
        )
        if not proof.ok:
            return _refusal(proof.reason or "pop_sig_invalid")
        return Answer.bytes(self.content, headers={"content-type": "text/plain; charset=utf-8"})


def _refusal(token: str) -> Answer:
    return Answer.json({"error": "delivery refused", "reason": token}, status=403)


def _flip_one_nibble(signature_hex: str) -> str:
    """Corrupt a signature by one nibble, leaving its length and alphabet intact.

    A truncated or non-hex value would be refused as malformed before any key was resolved,
    which is a different rejection from the one under test."""
    swapped = "0" if signature_hex[0] != "0" else "1"
    return swapped + signature_hex[1:]
