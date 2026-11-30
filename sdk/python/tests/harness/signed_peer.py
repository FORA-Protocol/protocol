"""A peer that verifies every request with the SDK's server-side verifier before it answers."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import httpx

from fora_sdk.keyresolver import StaticKeyResolver
from fora_sdk.server_verify import verify_request_server
from fora_sdk.wire import ProtocolVersion

from .client import AGENT, Answerer

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from fora_sdk.httpsig import VerifiedRequest
    from fora_sdk.keyresolver import KeyResolver

#: What a peer answers a verified request with when the test supplies no answer of its
#: own. Both ResourceResponse and every catalog response validate against it.
DEFAULT_ANSWER: dict[str, Any] = {"ver": ProtocolVersion, "exchange": "exchange.test"}


def server_verdict(
    method: str, url: str, body: bytes, headers: Mapping[str, str], resolver: KeyResolver
) -> VerifiedRequest:
    """``verify_request_server`` on one received request, its header names lowercased,
    at the wall clock."""
    return verify_request_server(
        method=method,
        url=url,
        body=body,
        headers={k.lower(): v for k, v in headers.items()},
        resolver=resolver,
        now=int(time.time()),
    )


def unauthenticated(verdict: VerifiedRequest) -> dict[str, str]:
    """The 401 envelope an Exchange answers a request that did not verify with."""
    return {"code": "unauthenticated", "message": verdict.reason or "signature"}


@dataclass(frozen=True)
class Received:
    """One request as the peer received it, and the verifier's verdict on it."""

    request: httpx.Request
    verdict: VerifiedRequest

    def header(self, name: str) -> str | None:
        return self.request.headers.get(name)


@dataclass
class SignedPeer(Answerer):
    """An httpx MockTransport peer that verifies the RFC 9421 signature first.

    ``keys`` maps the received Signature-Agent value to the resolver the verifier uses.
    ``answer`` builds the response for a request that verified; it defaults to a 200
    carrying :data:`DEFAULT_ANSWER`.
    """

    keys: Callable[[str], KeyResolver]
    answer: Callable[[httpx.Request], httpx.Response] | None = None
    seen: list[Received] = field(default_factory=list)

    def _respond(self, request: httpx.Request) -> httpx.Response:
        request.read()
        resolver = self.keys(request.headers.get("signature-agent", ""))
        verdict = server_verdict(
            request.method, str(request.url), request.content, request.headers, resolver
        )
        self.seen.append(Received(request=request, verdict=verdict))
        if not verdict.valid:
            return httpx.Response(401, json=unauthenticated(verdict))
        if self.answer is not None:
            return self.answer(request)
        return httpx.Response(200, json=DEFAULT_ANSWER)

    @classmethod
    def for_agent(
        cls, answer: Callable[[httpx.Request], httpx.Response] | None = None
    ) -> SignedPeer:
        """A peer that resolves ``AGENT``'s keyid to its public key in any directory."""
        return cls(
            keys=lambda _directory: StaticKeyResolver({AGENT.keyid: AGENT.key.raw_pub}),
            answer=answer,
        )

    @classmethod
    def answering(cls, body: Any, status: int = 200) -> SignedPeer:
        """A ``for_agent`` peer that answers ``body`` as JSON with ``status``."""
        return cls.for_agent(lambda _request: httpx.Response(status, json=body))

    def only(self) -> Received:
        """The single request this peer received; fails the test on any other count."""
        assert len(self.seen) == 1, f"expected exactly one request, peer saw {len(self.seen)}"
        return self.seen[0]


def envelope_response(status: int, envelope: dict[str, Any]) -> httpx.Response:
    """A Connect error answer carrying ``envelope`` verbatim."""
    return httpx.Response(
        status, content=json.dumps(envelope).encode(), headers={"content-type": "application/json"}
    )
