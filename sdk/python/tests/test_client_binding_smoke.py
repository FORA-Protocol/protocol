"""sdk/python httpx client-binding smoke.

An agent's Python client signs every outbound httpx POST to the Broker (RFC 9421),
receives offers, and has to verify their signatures before it acts on one. The
smoke drives that shape through the opt-in sdk/python httpx client binding (a
SigningTransport, the analogue of the Go RoundTripper over core's sign seam) AND
the core Verifier:

  - a client signs an outbound request via the core sign seam (RFC 9421 over the
    exact body bytes);
  - a returned offer is verified through the core Verifier with an INJECTED
    resolver → {verified, rejected}.

The binding composes the shipped L1 (httpsig.sign_request); the core adds NO new
crypto. This smoke pins the BINDING WIRING (client sign face + Verifier consumption
of a returned offer), the outermost surface such a client adopts.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from harness.exchange import offer_verifier

if TYPE_CHECKING:
    from harness.agent import Agent
    from harness.keys import Keys

_BROKER_URL = "https://broker.fora.test"


def test_client_signs_outbound_request_via_core_sign_seam(agent: Agent) -> None:
    # MCP's client sign face: the SigningTransport wraps an outbound httpx request
    # and signs it via the core over the EXACT body bytes (Content-Digest). The
    # smoke asserts the transport emits a signed request carrying the RFC 9421
    # Signature-Input / Signature headers — the seam MCP adopts.
    transport = agent.signer()

    signed = transport.sign_outbound(
        method="POST",
        url=f"{_BROKER_URL}/fora.v1/Discover",
        body=b'{"query":"x"}',
        authorization="",
    )
    emitted = {k.lower() for k in signed.headers}
    assert "signature-input" in emitted
    assert "signature" in emitted
    assert "content-digest" in emitted
    # The two covered headers whose value may be empty. Membership alone is the point
    # here: a signed request that omits either is refused by a conformant verifier, and
    # this smoke test passed for the whole life of that defect without them.
    assert "authorization" in emitted
    assert "signature-agent" in emitted


def test_client_verifies_returned_offer_through_verifier(keys: Keys) -> None:
    # MCP receives offers from the Broker and (the gap this closes) verifies them.
    # With an injected resolver, a returned offer flows through the core Verifier
    # into {verified, rejected}. This smoke pins the CONSUMPTION wiring, not the
    # JCS-byte parity (that is test_core_offer_verify_parity.py vs the shared
    # matrix). An offer with no resolvable key is rejected under Strict (fail-closed).
    verifier = offer_verifier(keys("binding-smoke").public)

    # An offer whose exchange has NO resolvable key → rejected (fail-closed),
    # observed through the same Verifier surface MCP would call.
    unresolvable = {"offer_id": "o1", "exchange": "unknown.example"}
    result = verifier.sort([unresolvable])
    assert len(result.verified) == 0
    assert len(result.rejected) == 1
    assert result.rejected[0].reason is not None
