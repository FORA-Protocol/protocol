"""SigningTransport.signature_agent — the signer's key-directory origin, required.

Every Web Bot Auth signature names its signer's key directory: the transport writes
the member ``sig1="<origin>"`` into Signature-Agent and the signature covers it as
``"signature-agent";key="sig1"``. A verifier rebuilds the base from the request it
RECEIVED, so the header has to arrive carrying exactly the member that was signed.

(a) an https-origin signature_agent → the header carries the one-member
    dictionary, and the keyed member appears in the Signature-Input covered list.

(b) no directory, or one that is not an https origin → nothing is signed. The old
    static-bootstrap case signed an EMPTY directory; the profile has no such form,
    and a verifier would have nowhere to resolve the key.

The whole emitted set is pinned against the Go oracle by the shared corpus, in
test_signrequest_parity.py; this file covers the signature_agent shapes directly.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from harness.client import AGENT, agent_signer

from fora_sdk.wba import SignatureAgentNotOriginError, SignatureAgentRequiredError

if TYPE_CHECKING:
    from fora_sdk.signing_transport import SigningTransport


def _make_transport(*, signature_agent: str = "") -> SigningTransport:
    """AGENT's signing transport at a fixed clock, signing from ``signature_agent``."""
    return agent_signer(signature_agent, now=lambda: 1_700_000_000.0)


# ---- (a) signature_agent configured → header present + covered ------------


def test_signature_agent_header_present_when_configured() -> None:
    """When signature_agent is set, signed.headers carries 'Signature-Agent'."""
    transport = _make_transport(signature_agent=AGENT.directory)
    signed = transport.sign_outbound(
        method="POST",
        url="https://broker.example/fora.v1/Discover",
        body=b'{"query":"x"}',
        authorization="",
    )
    header_keys_lower = {k.lower() for k in signed.headers}
    assert "signature-agent" in header_keys_lower, (
        f"Expected 'Signature-Agent' header; got headers: {list(signed.headers.keys())}"
    )


def test_signature_agent_covered_in_signature_input_when_configured() -> None:
    """When signature_agent is set, the Signature-Input covered list includes it."""
    transport = _make_transport(signature_agent=AGENT.directory)
    signed = transport.sign_outbound(
        method="POST",
        url="https://broker.example/fora.v1/Discover",
        body=b'{"query":"x"}',
        authorization="",
    )
    sig_input = signed.headers.get("signature-input") or signed.headers.get("Signature-Input") or ""
    assert '"signature-agent";key="sig1"' in sig_input, (
        f"Expected 'signature-agent' in Signature-Input covered set; got: {sig_input!r}"
    )


# ---- (b) no directory, or not an origin → refused before signing -----------


@pytest.mark.parametrize(
    ("signature_agent", "error"),
    [
        ("", SignatureAgentRequiredError),
        ("agent.example", SignatureAgentNotOriginError),
        ("https://agent.example/keys", SignatureAgentNotOriginError),
        ("https://agent.example:443", SignatureAgentNotOriginError),
    ],
    ids=["empty", "bare_host", "with_path", "default_port"],
)
def test_a_transport_without_an_origin_signs_nothing(
    signature_agent: str, error: type[Exception]
) -> None:
    transport = _make_transport(signature_agent=signature_agent)
    with pytest.raises(error):
        transport.sign_outbound(
            method="POST",
            url="https://broker.example/fora.v1/Discover",
            body=b'{"query":"x"}',
            authorization="",
        )


def test_the_emitted_member_is_the_one_the_signature_covers() -> None:
    """The header is the one-member dictionary, and Authorization is carried empty."""
    transport = _make_transport(signature_agent=AGENT.directory)
    signed = transport.sign_outbound(
        method="POST",
        url="https://broker.example/fora.v1/Discover",
        body=b'{"query":"x"}',
        authorization="",
    )
    assert signed.headers["signature-agent"] == f'sig1="{AGENT.directory}"'
    assert signed.headers["authorization"] == ""
