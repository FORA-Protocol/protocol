"""sdk/python Web Bot Auth -01 Signature-Agent parity against the shared Go oracle.

The Go SDK reads and sends draft-ietf-webbotauth-httpsig-protocol-01 (WG-01)
Signature-Agent values; wba-signature-agent-vectors.json records, for each wire value,
the key directory URL and identity the Go verifier reads from it or the typed refusal it
answers with, and what a signer configured with a value sends. This suite replays every
row through the Python public faces: ``verify_request_server`` for the verdict, reason
and Accept-Signature, ``verify_request`` for the typed refusal, and ``SigningTransport``
for the signer rows.

The Python reader still implements -00. The rows it does not meet yet are listed in
wba01_pending.PENDING_WBA_01, the one list every replay reads, each with the WG-01 rule it
needs and the outcome the SDK produces today, as STRICT expected failures that fail for
that outcome only. An unlisted row that fails is a regression.
"""

from __future__ import annotations

import importlib
import pathlib
from typing import TYPE_CHECKING, Any

import pytest
from harness import wba01_pending
from harness.agent import AGENT_KEY_ID
from harness.corpus import GO_TESTDATA, load_json, row_refusal
from harness.replay import (
    MemoryReplayStore,
    identity_of,
    key_directory_of,
    vector_headers,
    vector_keyid,
    vector_resolver,
)
from harness.wba01_pending import (
    PENDING_WBA_01,
    Wba01Observer,
    raised_outcome,
    sign_outcome,
    verify_outcome,
    wba01_param,
)

from fora_sdk import HttpRequest, SigningTransportOptions, wba
from fora_sdk.b64 import b64url_decode
from fora_sdk.httpsig import verify_request, verify_request_server
from fora_sdk.signing_transport import SigningTransport

if TYPE_CHECKING:
    from harness.keys import Keys

_CORPUS = "wba-signature-agent-vectors"

_DOC = load_json(GO_TESTDATA / "wba-signature-agent-vectors.json")
_VECTORS: list[dict[str, Any]] = _DOC["vectors"]
_SIGNER: list[dict[str, Any]] = _DOC["signer"]


def _error_class(token: str) -> str:
    """The exception a Python signer raises for a refusal token: the token in CamelCase,
    ``signature_agent_required`` as ``SignatureAgentRequiredError``. The corpus records
    the names the SDKs use, so no table maps them."""
    return "".join(word.capitalize() for word in token.split("_")) + "Error"


def _params(kind: str, face: str, rows: list[dict[str, Any]]) -> list[object]:
    return [wba01_param(row, _CORPUS, f"{kind}/{row['name']}", face) for row in rows]


def _joined_signature_agent(row: dict[str, Any]) -> str:
    lines = [str(row["signature_agent"])]
    lines += [str(v) for v in (row.get("extra_headers") or {}).values()]
    return ", ".join(lines)


def test_every_pending_entry_names_a_corpus_row() -> None:
    # An entry for a row no corpus carries marks nothing, so the port could never
    # see it shrink. Each one must name a row of its corpus and a face.
    rows: dict[str, set[str]] = {
        _CORPUS: {f"vectors/{v['name']}" for v in _VECTORS}
        | {f"signer/{v['name']}" for v in _SIGNER},
    }
    for corpus in ("sign-request-vectors", "multisig-chain-vectors"):
        vectors = load_json(GO_TESTDATA / f"{corpus}.json")["vectors"]
        rows[corpus] = {str(v["name"]) for v in vectors}
    rows["pop-vectors"] = {str(v["name"]) for v in load_json(GO_TESTDATA / "pop-vectors.json")}
    for entry in PENDING_WBA_01:
        corpus, rest = entry.split("#", 1)
        row, face = rest.rsplit(":", 1)
        assert face in ("sign", "verify"), entry
        assert row in rows.get(corpus, set()), entry


def test_every_pending_entry_is_registered_by_a_test() -> None:
    # An entry no test registers for its face marks nothing: it never fails, so the
    # rule "delete each entry when its row passes" would never remove it. Every module
    # that reads the list is imported, which registers its keys whichever subset of
    # the suite pytest collected.
    tests = pathlib.Path(__file__).resolve().parent
    for path in sorted(tests.glob("test_*.py")):
        if "wba01_pending" in path.read_text(encoding="utf8"):
            importlib.import_module(path.stem)
    unregistered = sorted(set(PENDING_WBA_01) - wba01_pending.REGISTERED)
    assert not unregistered, f"pending entries no test registers: {unregistered}"


def test_the_corpus_pins_draft_01() -> None:
    assert _DOC["draft"] == "draft-ietf-webbotauth-httpsig-protocol-01"


@pytest.mark.parametrize("row", _params("vectors", "verify", _VECTORS))
def test_verifier_row(row: dict[str, Any], wba01: Wba01Observer) -> None:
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
    wba01.observe(verify_outcome(verdict.valid, verdict.reason, verdict.accept_signature))
    refusal = row_refusal(row)
    if refusal == "":
        assert verdict.valid is True, verdict.reason
        assert verdict.signature_agent == row["expected_signature_agent"]
        assert resolver.calls == [(str(row["expected_signature_agent"]), keyid)]
        assert identity_of(verdict) == row["expected_identity"]
        assert key_directory_of(verdict) == row["expected_key_directory"]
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


@pytest.mark.parametrize("row", _params("signer", "sign", _SIGNER))
def test_signer_row(row: dict[str, Any], wba01: Wba01Observer, keys: Keys) -> None:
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
        wba01.observe(raised_outcome(exc))
        error = getattr(wba, _error_class(refusal), None) if refusal else None
        assert error is not None, f"refused with {type(exc).__name__}: {exc}"
        assert isinstance(exc, error), f"refused with {type(exc).__name__}: {exc}"
        return
    wba01.observe(sign_outcome(signed.headers["signature-agent"]))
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
    assert key_directory_of(verdict) == row["expected_key_directory"]
