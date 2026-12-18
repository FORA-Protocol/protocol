"""sdk/python Web Bot Auth -01 Signature-Agent parity against the shared Go oracle.

The Go SDK reads and sends draft-ietf-webbotauth-httpsig-protocol-01 (WG-01)
Signature-Agent values; wba-signature-agent-vectors.json records, for each wire value,
the key directory URL and identity the Go verifier reads from it or the typed refusal it
answers with, and what a signer configured with a value sends. This suite replays every
row through the Python public faces: ``verify_request_server`` for the verdict, reason
and Accept-Signature, ``verify_request`` for the typed refusal, and ``SigningTransport``
for the signer rows. The signer rows also go through the client's signed call and its
delivery fetch, as Go replays them through its client's signed faces: a value the signer
refuses is a malformed call that carries the row's token, and nothing reaches the peer.
"""

from __future__ import annotations

import contextlib
from typing import TYPE_CHECKING, Any

import pytest
from harness.agent import AGENT_KEY_ID
from harness.answers import Answer
from harness.clients import discover_query
from harness.corpus import GO_TESTDATA, load_json, row_refusal
from harness.replay import (
    MemoryReplayStore,
    vector_headers,
    vector_keyid,
    vector_resolver,
)

from fora_sdk import HttpRequest, SigningTransportOptions, refusal_reason, wba
from fora_sdk.b64 import b64url_decode
from fora_sdk.client import CallError, CallErrorKind
from fora_sdk.hosts import host_of
from fora_sdk.httpsig import verify_request, verify_request_server
from fora_sdk.signing_transport import SigningTransport

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.agent import Agent
    from harness.clients import ClientFactory
    from harness.faces import Face
    from harness.keys import Keys
    from harness.peers import Peer

_DOC = load_json(GO_TESTDATA / "wba-signature-agent-vectors.json")


def _error_class(token: str) -> str:
    """The exception a Python signer raises for a refusal token: the token in CamelCase,
    ``signature_agent_required`` as ``SignatureAgentRequiredError``. The corpus records
    the names the SDKs use, so no table maps them."""
    return "".join(word.capitalize() for word in token.split("_")) + "Error"


def _joined_signature_agent(row: dict[str, Any]) -> str:
    lines = [str(row["signature_agent"])]
    lines += [str(v) for v in (row.get("extra_headers") or {}).values()]
    return ", ".join(lines)


def test_the_corpus_pins_draft_01() -> None:
    assert _DOC["draft"] == "draft-ietf-webbotauth-httpsig-protocol-01"


@pytest.mark.corpus("wba-signature-agent.vectors")
def test_verifier_row(row: dict[str, Any]) -> None:
    keyid = vector_keyid(row)
    pub = b64url_decode(str(row["resolver_pubkey_b64url"]))
    resolver = vector_resolver(row)
    verdict = verify_request_server(
        HttpRequest(
            method=str(row["method"]),
            url=str(row["url"]),
            body=bytes.fromhex(str(row["body_hex"])),
            headers=vector_headers(row),
        ),
        resolver=resolver,
        replay_store=MemoryReplayStore(),
        now=int(row["now"]),
    )
    refusal = row_refusal(row)
    if refusal == "":
        assert verdict.valid is True, verdict.reason
        assert verdict.signature_agent == row["expected_signature_agent"]
        assert resolver.calls == [(str(row["expected_signature_agent"]), keyid)]
        assert verdict.key_directory == row["expected_key_directory"]
        assert host_of(verdict.key_directory or "") == row["expected_identity"]
        return
    assert verdict.valid is False
    # Every refusal in this corpus is a single-signature one, which the server face
    # reports under the reason "signature"; the typed token comes from verify_request.
    assert verdict.reason == "signature"
    assert verdict.accept_signature == (row.get("expected_accept_signature") or None)
    assert resolver.calls == []
    # The typed refusal, through the primitive face.
    typed = verify_request(
        HttpRequest(
            method=str(row["method"]),
            url=str(row["url"]),
            body=bytes.fromhex(str(row["body_hex"])),
            headers={
                "signature-input": str(row["signature_input"]),
                "signature": str(row["signature"]),
                "content-digest": str(row["content_digest"]),
                "authorization": str(row["authorization"]),
                "signature-agent": _joined_signature_agent(row),
            },
        ),
        pubkey=pub,
        now=int(row["now"]),
    )
    assert typed.valid is False
    assert typed.reason == refusal


_SIGNER_SEED = bytes(range(1, 33))
_SIGNER_URL = "https://broker.example/fora.v1.BrokerService/Fetch"


@pytest.mark.corpus("wba-signature-agent.signer")
def test_signer_row(row: dict[str, Any], keys: Keys) -> None:
    transport = SigningTransport(
        SigningTransportOptions(
            signer_seed=_SIGNER_SEED,
            keyid=AGENT_KEY_ID,
            now=lambda: 1_700_000_000.0,
            signature_agent=str(row["configured"]),
        )
    )
    refusal = row_refusal(row)
    try:
        signed = transport.sign_outbound(
            method="POST", url=_SIGNER_URL, body=b"{}", authorization=""
        )
    except wba.SignatureProfileError as exc:
        error = getattr(wba, _error_class(refusal), None) if refusal else None
        assert error is not None, f"refused with {type(exc).__name__}: {exc}"
        assert isinstance(exc, error), f"refused with {type(exc).__name__}: {exc}"
        assert refusal_reason(exc) == refusal
        return
    assert refusal == "", f"signed what the oracle refuses as {refusal}"
    assert signed.headers["signature-agent"] == row["signature_agent"]
    pub = keys.from_seed(_SIGNER_SEED.hex()).public
    verdict = verify_request(
        HttpRequest(
            method="POST",
            url=_SIGNER_URL,
            body=b"{}",
            headers={
                "signature-input": signed.headers["signature-input"],
                "signature": signed.headers["signature"],
                "content-digest": signed.headers["content-digest"],
                "authorization": "",
                "signature-agent": signed.headers["signature-agent"],
            },
        ),
        pubkey=pub,
        now=1_700_000_010,
    )
    assert verdict.valid is True, verdict.reason
    assert verdict.key_directory == row["expected_key_directory"]


#: The client's signed faces, each driven with every signer row, as Go's signedFaces.
_SIGNED_FACES: dict[str, Callable[[Any, Peer], Any]] = {
    "signed_call": lambda sdk, _peer: sdk.discover(discover_query()),
    "delivery_fetch": lambda sdk, peer: sdk.fetch(peer.url_for("/doc")),
}


@pytest.mark.corpus("wba-signature-agent.signer")
@pytest.mark.parametrize("signed_face", sorted(_SIGNED_FACES))
def test_signer_row_on_a_signed_face(
    row: dict[str, Any],
    signed_face: str,
    face: Face,
    peer: Peer,
    client: ClientFactory,
    agent: Agent,
) -> None:
    """A value the signer refuses is a malformed call that carries the row's token, and the
    peer sees no connection and no request. A value it accepts reaches the same peer with the
    member the row records: the positive control of that absence."""
    peer.answer(Answer.bytes(b"", 500))
    sdk = client(peer, signer=agent.signer(str(row["configured"])))
    call = _SIGNED_FACES[signed_face]
    refusal = row_refusal(row)
    if refusal:
        with pytest.raises(CallError) as caught:
            face.run(call(sdk, peer))
        assert caught.value.kind is CallErrorKind.MALFORMED, caught.value
        assert refusal_reason(caught.value) == refusal
        assert peer.requests == []
        assert peer.connections == 0
        return
    with contextlib.suppress(CallError):
        face.run(call(sdk, peer))
    (request,) = peer.requests
    assert request.header("signature-agent") == row["signature_agent"]
