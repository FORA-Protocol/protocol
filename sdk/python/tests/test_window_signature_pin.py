"""Window-refactor signature regression pin (Python side).

The window-injection refactor sources SigningTransport's (created, expires) from an injected
window (default clock_window(time.time, ttl_sec)) instead of the inline
``created = int(self._now()); expires = created + ttl`` mint. clock_window
MUST int()-truncate so the produced RFC 9421 @signature-params bytes stay
byte-identical. This pin captures the CURRENT (pre-refactor) behaviour and MUST
STAY GREEN after the refactor:
  - given a fractional now, created = int(now()), expires = created+ttl, emitted
    verbatim in the Signature-Input inner list;
  - sign_outbound is byte-deterministic for a fixed seed + fixed now (Ed25519).

GREEN NOW by design (characterization guard, not a missing-face red). It imports
only the shipped SigningTransport; if the refactor drops the truncation or
changes the window, the assertions below fail.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from harness.replay import NONCE_PARAM

from fora_sdk import HttpRequest, SignOptions
from fora_sdk.httpsig import sign_request

if TYPE_CHECKING:
    from harness.agent import Agent

_URL = "https://broker.fora.test/fora.v1/Discover"
_BODY = b'{"query":"x"}'
# A fractional-second now: int(1_700_000_000.987) == 1_700_000_000.
_NOW = 1_700_000_000.987
_TTL = 300
_EXPECT_CREATED = 1_700_000_000
_EXPECT_EXPIRES = 1_700_000_300


def _sign(agent: Agent) -> dict[str, str]:
    transport = agent.signer(now=lambda: _NOW, ttl_sec=_TTL)
    return transport.sign_outbound(method="POST", url=_URL, body=_BODY, authorization="").headers


def test_signing_transport_truncates_created_in_signature_input(agent: Agent) -> None:
    headers = _sign(agent)
    sig_input = headers["signature-input"]
    assert f"created={_EXPECT_CREATED}" in sig_input  # truncated, not .987
    assert f"expires={_EXPECT_EXPIRES}" in sig_input


def test_signing_transport_is_deterministic_for_fixed_seed_now_and_nonce(agent: Agent) -> None:
    # The nonce is random per signature, so the bytes are pinned by signing the same request
    # with the L1 signer under the nonce the transport chose.
    headers = _sign(agent)
    chosen = NONCE_PARAM.search(headers["signature-input"])
    assert chosen is not None
    resigned = sign_request(
        HttpRequest(method="POST", url=_URL, body=_BODY, headers={"authorization": ""}),
        signer_seed=agent.keys.seed,
        keyid=agent.key_id,
        options=SignOptions(
            created=_EXPECT_CREATED,
            expires=_EXPECT_EXPIRES,
            signature_agent=agent.directory_url,
            nonce=chosen.group(1),
        ),
    )
    assert headers["signature-input"] == resigned.signature_input
    assert headers["signature"] == resigned.signature
