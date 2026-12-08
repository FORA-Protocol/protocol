"""SigningTransport stamps a fresh RFC 9421 nonce on every signature.

Ed25519 is deterministic and created/expires have one-second resolution, so
without the nonce two identical requests in the same second sign to the same
bytes and the replay store refuses the second one. These tests pin that the
nonce removes that collision and that replay protection still holds.
"""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING

import pytest
from harness.clocks import SIGNED_AT, SIGNED_UNTIL
from harness.exchange import DISCOVER_URL
from harness.replay import NONCE_PARAM, MemoryReplayStore, vector_headers

from fora_sdk import HttpRequest, SignOptions
from fora_sdk.httpsig import VerifiedRequest, sign_request, verify_request_server

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.agent import Agent

    from fora_sdk.signing_transport import SigningTransport

_BODY = b'{"ver":"1"}'
_NOW = SIGNED_AT + 10
# The TTL a store is told: until the last second the signature verifies, inclusive.
_REPLAY_TTL = SIGNED_UNTIL - _NOW + 1


def _transport(agent: Agent) -> SigningTransport:
    # A fixed window: created/expires are identical on every signature, the
    # collision condition.
    return agent.signer(window=lambda: (SIGNED_AT, SIGNED_UNTIL))


def _sign(agent: Agent, transport: SigningTransport | None = None) -> dict[str, str]:
    transport = transport or _transport(agent)
    return transport.sign_outbound(
        method="POST", url=DISCOVER_URL, body=_BODY, authorization=""
    ).headers


class _Server:
    def __init__(self, agent: Agent) -> None:
        self.store = MemoryReplayStore()
        self.resolver = agent.resolver()

    def verify(self, headers: dict[str, str]) -> VerifiedRequest:
        return verify_request_server(
            HttpRequest(method="POST", url=DISCOVER_URL, body=_BODY, headers=headers),
            resolver=self.resolver,
            replay_store=self.store,
            now=_NOW,
            max_signature_age=SIGNED_UNTIL - SIGNED_AT,
        )


def test_identical_requests_get_unique_signatures_and_both_pass(agent: Agent) -> None:
    server = _Server(agent)
    # One transport for both requests: a nonce made once per transport instead of
    # once per signature would make these two requests collide.
    transport = _transport(agent)
    first, second = _sign(agent, transport), _sign(agent, transport)

    n1 = NONCE_PARAM.search(first["signature-input"])
    n2 = NONCE_PARAM.search(second["signature-input"])
    assert n1 and n2
    # 64 random bytes, 86 base64url characters: the length the Web Bot Auth test
    # vectors use, and the one widely deployed verifiers require.
    assert len(n1.group(1)) == 86
    assert len(base64.urlsafe_b64decode(n1.group(1) + "==")) == 64
    assert n1.group(1) != n2.group(1)
    assert first["signature"] != second["signature"]
    # Only the nonce differs: created/expires are unchanged.
    assert NONCE_PARAM.sub("", first["signature-input"]) == NONCE_PARAM.sub(
        "", second["signature-input"]
    )

    assert server.verify(first).valid is True
    assert server.verify(second).valid is True
    # Two distinct replay entries, each kept until its signature expires.
    assert list(server.store.seen.values()) == [_REPLAY_TTL, _REPLAY_TTL]


def test_exact_replay_is_rejected(agent: Agent) -> None:
    server = _Server(agent)
    headers = _sign(agent)
    assert server.verify(headers).valid is True
    verdict = server.verify(dict(headers))
    assert verdict.valid is False
    assert verdict.reason == "replay"


@pytest.mark.parametrize(
    "edit",
    [
        lambda s: NONCE_PARAM.sub(';nonce="' + "A" * 86 + '"', s),
        lambda s: NONCE_PARAM.sub("", s),
    ],
    ids=["changed", "removed"],
)
def test_changed_or_removed_nonce_fails_verification(
    edit: Callable[[str], str], agent: Agent
) -> None:
    headers = _sign(agent)
    headers["signature-input"] = edit(headers["signature-input"])
    verdict = _Server(agent).verify(headers)
    assert verdict.valid is False
    assert verdict.reason == "signature"


def test_a_signature_without_nonce_is_accepted(agent: Agent) -> None:
    # WG-00 lets a signer omit the nonce; a FORA verifier accepts one without it.
    signed = sign_request(
        HttpRequest(method="POST", url=DISCOVER_URL, body=_BODY),
        signer_seed=agent.keys.seed,
        keyid=agent.key_id,
        options=SignOptions(
            created=SIGNED_AT, expires=SIGNED_UNTIL, signature_agent=agent.directory_url
        ),
    )
    assert "nonce" not in signed.signature_input
    assert _Server(agent).verify(vector_headers(signed)).valid is True


@pytest.mark.parametrize("nonce", ['abc";expires=1', "a\\b", "a b", "abc=", "a+b/c", "\u00e9"])
def test_helper_rejects_nonce_outside_base64url(nonce: str, agent: Agent) -> None:
    # A quote would end the quoted parameter early, and the SDKs would write
    # different bytes for the same input. Go and TS test the same cases.
    with pytest.raises(ValueError, match="base64url"):
        sign_request(
            HttpRequest(method="POST", url=DISCOVER_URL, body=_BODY),
            signer_seed=agent.keys.seed,
            keyid=agent.key_id,
            options=SignOptions(
                created=SIGNED_AT,
                expires=SIGNED_UNTIL,
                signature_agent=agent.directory_url,
                nonce=nonce,
            ),
        )
