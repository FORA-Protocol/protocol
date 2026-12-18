"""SigningTransport.signature_agent — the signer's key directory, required.

Every Web Bot Auth signature names its signer's key directory: the transport writes
the member ``sig1="<key directory URL>"`` into Signature-Agent and the signature covers
it as ``"signature-agent";key="sig1"``. A verifier rebuilds the base from the request it
RECEIVED, so the header has to arrive carrying exactly the member that was signed.

(a) a signature_agent that is the bare https origin → the header carries the
    one-member dictionary naming the origin's key directory URL, and the keyed member
    appears in the Signature-Input covered list.

(b) no directory, or a value that names none → nothing is signed. The old
    static-bootstrap case signed an EMPTY directory; the profile has no such form,
    and a verifier would have nowhere to resolve the key.

The whole emitted set is pinned against the Go oracle by the shared corpus, in
test_signrequest_parity.py; this file covers the signature_agent shapes directly.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from fora_sdk.wba import (
    SignatureAgentNotKeyDirectoryError,
    SignatureAgentNotOriginError,
    SignatureAgentRequiredError,
)

if TYPE_CHECKING:
    from harness.agent import Agent

    from fora_sdk.signing_transport import SigningTransport


def _make_transport(agent: Agent, *, signature_agent: str = "") -> SigningTransport:
    """The agent's signing transport at a fixed clock, signing from ``signature_agent``."""
    return agent.signer(signature_agent, now=lambda: 1_700_000_000.0)


def _sign(transport: SigningTransport) -> dict[str, str]:
    """The headers ``transport`` emits for one Broker request."""
    return transport.sign_outbound(
        method="POST",
        url="https://broker.fora.test/fora.v1/Discover",
        body=b'{"query":"x"}',
        authorization="",
    ).headers


# ---- (a) signature_agent configured → header present + covered ------------


def test_signature_agent_header_present_when_configured(agent: Agent) -> None:
    """When signature_agent is set, the headers carry 'Signature-Agent'."""
    transport = _make_transport(agent, signature_agent=agent.directory_url)
    headers = _sign(transport)
    header_keys_lower = {k.lower() for k in headers}
    assert "signature-agent" in header_keys_lower, (
        f"Expected 'Signature-Agent' header; got headers: {list(headers.keys())}"
    )


def test_signature_agent_covered_in_signature_input_when_configured(agent: Agent) -> None:
    """When signature_agent is set, the Signature-Input covered list includes it."""
    transport = _make_transport(agent, signature_agent=agent.directory_url)
    headers = _sign(transport)
    sig_input = headers.get("signature-input") or headers.get("Signature-Input") or ""
    assert '"signature-agent";key="sig1"' in sig_input, (
        f"Expected 'signature-agent' in Signature-Input covered set; got: {sig_input!r}"
    )


# ---- (b) no directory, or not an origin → refused before signing -----------


@pytest.mark.parametrize(
    ("signature_agent", "error"),
    [
        ("", SignatureAgentRequiredError),
        ("agent.example", SignatureAgentNotOriginError),
        ("https://agent.example/keys", SignatureAgentNotKeyDirectoryError),
        ("https://agent.example:443", SignatureAgentNotOriginError),
    ],
    ids=["empty", "bare_host", "with_path", "default_port"],
)
def test_a_transport_without_an_origin_signs_nothing(
    signature_agent: str, error: type[Exception], agent: Agent
) -> None:
    transport = _make_transport(agent, signature_agent=signature_agent)
    with pytest.raises(error):
        _sign(transport)


def test_the_emitted_member_is_the_one_the_signature_covers(agent: Agent) -> None:
    """The header is the one-member dictionary, and Authorization is carried empty."""
    transport = _make_transport(agent, signature_agent=agent.directory_url)
    headers = _sign(transport)
    assert (
        headers["signature-agent"]
        == f'sig1="{agent.directory_url}/.well-known/http-message-signatures-directory"'
    )
    assert headers["authorization"] == ""
