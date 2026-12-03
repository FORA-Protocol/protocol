"""Signed-URL + RFC 9421 GET-PoP byte-parity (Python side).

Mirrors the sdk/ts sibling sdk/ts/tests/signedurl-pop.parity.test.ts in pytest.

The Core Invariant for these two helpers is byte-identical verdicts to the
sdk/go oracle.

This suite asserts sdk/python verify reaches the recorded outcome for each
vector: ``accepted``, or ``refused:`` and the token its verdict reports.

LOAD-BEARING (why signed vectors come from the Go signer, never hand-authored):
SignURLEd25519 emits the URL with a SORTED query (url.Values.Encode()); the
verifier does NOT re-sort — it only strips `sig` and verifies "GET\n<url>".
They agree ONLY when the verifier is fed the Go signer's canonically-sorted
output. Hand-authored vectors would silently defeat that guard.

PoP portability (per the plan step 5 + the sdk/ts sibling): the PoP verifier
MUST expose the Ed25519 verify primitive as an INJECTABLE dependency, with a
default that uses `cryptography`. This suite drives BOTH a default-primitive
case (byte-identical output observed on the default path, not merely asserted in
prose) AND an injected-primitive case — the verdict MUST match on both paths
because the byte contract is the signature base, not the primitive.
"""

from __future__ import annotations

from typing import Any

import pytest
from harness.corpus import (
    GO_TESTDATA,
    cases,
    expected_outcome,
    load_json,
    outcome_of,
    own_result_applies,
    row_named,
)
from harness.origin import ed25519_verifies
from harness.replay import key_directory_of, verify_signedurl_row
from harness.wba01_pending import Wba01Observer, verify_outcome, wba01_cases

from fora_sdk.pop import AGENT_KEY_HEADER, Ed25519Verify, PopResult, verify_agent_binding
from fora_sdk.signedurl import verify_ed25519_signed_url

_SIGNEDURL_VECTORS = load_json(GO_TESTDATA / "signedurl-vectors.json")
_POP_VECTORS = load_json(GO_TESTDATA / "pop-vectors.json")


# ---- signed-URL verify -----------------------------------------------------
def test_signedurl_vector_file_is_nonempty() -> None:
    assert len(_SIGNEDURL_VECTORS) > 0


@pytest.mark.parametrize(("pointer", "vector"), cases("signedurl", _SIGNEDURL_VECTORS))
def test_signedurl_verify_matches_go_oracle(pointer: str, vector: dict[str, Any]) -> None:
    result = verify_signedurl_row(vector, int(vector["now_unix"]))
    want = expected_outcome(pointer, str(vector["outcome"]))
    assert outcome_of(result.valid, result.reason) == want


@pytest.mark.parametrize("exp", ["%D9%A1%D9%A7%D9%A0%D9%A0", "%C2%B2"])
def test_signedurl_verify_refuses_an_exp_of_non_ascii_digits(exp: str) -> None:
    # Arabic-Indic digits, and a superscript two, are digits to str.isdigit but not the
    # ASCII digits exp is written in: the verifier refuses them as bad_exp_encoding.
    result = verify_ed25519_signed_url(
        f"https://cdn.example/d?exp={exp}&kid=k&sig=AAAA",
        now=1,
        resolve_key=lambda _kid: bytes(32),
    )
    assert outcome_of(result.valid, result.reason) == "refused:bad_exp_encoding"


# ---- RFC 9421 GET-PoP verify ----------------------------------------------
def test_pop_vector_file_is_nonempty() -> None:
    assert len(_POP_VECTORS) > 0


def _pop_headers(vector: dict[str, object]) -> dict[str, str]:
    """RFC 9421 PoP headers as the verifier receives them off the wire. An empty
    ``signature_agent``, ``signature_input`` or ``signature`` is a header the request
    does not carry at all."""
    headers = {AGENT_KEY_HEADER: str(vector["presented_key_b64url"])}
    for field, name in (
        ("signature_agent", "signature-agent"),
        ("signature_input", "signature-input"),
        ("signature", "signature"),
    ):
        if vector[field]:
            headers[name] = str(vector[field])
    return headers


def _assert_oracle_verdict(
    pointer: str, result: PopResult, vector: dict[str, object], wba01: Wba01Observer
) -> None:
    """The outcome and the Accept-Signature value the Go VerifyAgentBinding reached
    for this vector, and the key directory an accepted proof names. The verdict is
    reported to the WG-01 pending list first. A row this port lists as an expected
    failure records only its outcome, so its other columns are not compared."""
    wba01.observe(verify_outcome(result.ok, result.reason, result.accept_signature))
    want = expected_outcome(pointer, str(vector["outcome"]))
    assert outcome_of(result.ok, result.reason) == want
    if own_result_applies(pointer):
        expected_accept = vector.get("expected_accept_signature") or None
        assert result.accept_signature == expected_accept
        if result.ok:
            assert key_directory_of(result) == vector["expected_key_directory"]


def _verify_pop_vector(
    vector: dict[str, object], verify_ed25519: Ed25519Verify | None = None
) -> PopResult:
    """Verify the proof a pop vector carries, at the vector's own instant."""
    return verify_agent_binding(
        method=str(vector["method"]),
        url=str(vector["url"]),
        headers=_pop_headers(vector),
        agent_id=str(vector["agent_id"]),
        now=int(vector["now_unix"]),
        verify_ed25519=verify_ed25519,
    )


#: One case per pop row, marked when the WG-01 pending list holds the row's verify face.
_POP_VERIFY_CASES = wba01_cases("pop", _POP_VECTORS, "pop-vectors", "verify")


@pytest.mark.parametrize(("pointer", "vector"), _POP_VERIFY_CASES)
def test_pop_verify_default_primitive_matches_go_oracle(
    pointer: str, vector: dict[str, object], wba01: Wba01Observer
) -> None:
    # DEFAULT-primitive path: verify_agent_binding uses its built-in
    # `cryptography` Ed25519 verify. Observes byte-identical verdict on the
    # default path — no injected primitive.
    result = _verify_pop_vector(vector)
    _assert_oracle_verdict(pointer, result, vector, wba01)
    # A proof that verifies names the agent's key directory, as its member carries it.
    if result.ok:
        assert result.signature_agent == str(vector["agent_directory"])


@pytest.mark.parametrize(("pointer", "vector"), _POP_VERIFY_CASES)
def test_pop_verify_injected_primitive_matches_go_oracle(
    pointer: str, vector: dict[str, object], wba01: Wba01Observer
) -> None:
    # INJECTED-primitive path: same vectors verified through a caller-supplied
    # Ed25519 verify primitive (the non-default-crypto path). The verdict MUST
    # match the default path — the byte contract is the signature base, not the
    # primitive.
    result = _verify_pop_vector(vector, verify_ed25519=ed25519_verifies)
    _assert_oracle_verdict(pointer, result, vector, wba01)


def test_pop_a_covered_component_the_request_cannot_supply_is_refused_with_accept() -> None:
    # A superset proof covering a header the request does not carry cannot have its base
    # rebuilt. The Go oracle answers bad_covered_components with Accept-Signature, and so
    # does this face: the fetcher fixes it by covering what it sends.
    from fora_sdk.pop import POP_ACCEPT_SIGNATURE

    vector = row_named(_POP_VECTORS, "superset_authority_first_and_agent_key")
    headers = _pop_headers(vector)
    headers["signature-input"] = str(vector["signature_input"]).replace(
        f'"{AGENT_KEY_HEADER}"', '"x-missing-header"'
    )
    result = verify_agent_binding(
        method=str(vector["method"]),
        url=str(vector["url"]),
        headers=headers,
        agent_id=str(vector["agent_id"]),
        now=int(vector["now_unix"]),
    )
    assert (result.ok, result.reason, result.accept_signature) == (
        False,
        "bad_covered_components",
        POP_ACCEPT_SIGNATURE,
    )


@pytest.mark.parametrize(
    ("url", "authority"),
    [
        ("https://CDN.Example/doc?x=1", "cdn.example"),
        ("https://cdn.example:8443/a%2Fb", "cdn.example:8443"),
        ("https://user@cdn.example/doc", "cdn.example"),
        ("https://cdn.example?x=1", "cdn.example"),
    ],
)
def test_authority_is_read_off_the_url_text(url: str, authority: str) -> None:
    from fora_sdk._sigbase import authority_of

    assert authority_of(url) == authority
