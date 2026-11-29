"""Signed-URL + RFC 9421 GET-PoP byte-parity (Python side).

Mirrors the sdk/ts sibling sdk/ts/tests/signedurl-pop.parity.test.ts in pytest.

The Core Invariant for these two helpers is byte-identical verdicts to the
sdk/go oracle. Both shared vector files already exist (emitted by the Go golden
emitter):

  sdk/go/helpers/testdata/signedurl-vectors.json
  sdk/go/helpers/testdata/pop-vectors.json        (RFC 9421 GET-PoP output)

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

from typing import TYPE_CHECKING, Any

import pytest
from conftest import GO_TESTDATA, load_json
from corpus_harness import ACCEPTED, cases, expected_outcome, outcome_of, own_result_applies
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from fora_sdk.b64 import b64url_decode
from fora_sdk.pop import PopResult, verify_agent_binding
from fora_sdk.signedurl import ResolveKey, SignedUrlResult, verify_ed25519_signed_url

if TYPE_CHECKING:
    from collections.abc import Callable

_SIGNEDURL_VECTORS = load_json(GO_TESTDATA / "signedurl-vectors.json")
_POP_VECTORS = load_json(GO_TESTDATA / "pop-vectors.json")


# ---- signed-URL verify -----------------------------------------------------
def test_signedurl_vector_file_is_nonempty() -> None:
    assert len(_SIGNEDURL_VECTORS) > 0


@pytest.mark.parametrize(("pointer", "vector"), cases("signedurl", _SIGNEDURL_VECTORS))
def test_signedurl_verify_matches_go_oracle(pointer: str, vector: dict[str, object]) -> None:
    pub = b64url_decode(str(vector["pub_b64url"]))
    kid = str(vector["kid"])

    # Key resolution is INJECTED (ADR-020 §4): the resolver returns the vector's
    # public key for the matching kid, None otherwise. `now` is injected so the
    # L1 verify reads no wall clock.
    def resolve_key(claimed_kid: str | None) -> bytes | None:
        return pub if claimed_kid == kid else None

    result = verify_ed25519_signed_url(
        str(vector["signed_url"]),
        now=int(vector["now_unix"]),
        resolve_key=resolve_key,
    )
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


def _rows_with_outcome(outcome: str) -> list[dict[str, Any]]:
    return [v for v in _SIGNEDURL_VECTORS if v["outcome"] == outcome]


_ACCEPTED_ROWS = cases("signedurl", _rows_with_outcome(ACCEPTED))
_EXPIRED_ROWS = cases("signedurl", _rows_with_outcome("refused:expired"))


def test_signedurl_rows_hold_a_bound_accepted_url_and_an_expired_url() -> None:
    # The three tests below take their rows from these two selections.
    assert any(v["agent_id"] for v in _rows_with_outcome(ACCEPTED))
    assert _rows_with_outcome("refused:expired")


@pytest.mark.parametrize(("pointer", "vector"), _ACCEPTED_ROWS)
def test_signedurl_verify_expired_verdict_carries_kid_and_agent_id(
    pointer: str, vector: dict[str, Any]
) -> None:
    # An accepted row verified at its own exp: the signature verifies, so the verdict is
    # expired and carries the URL's kid and agent_id.
    pub = b64url_decode(str(vector["pub_b64url"]))
    result = verify_ed25519_signed_url(
        str(vector["signed_url"]), now=int(vector["exp_unix"]), resolve_key=lambda _kid: pub
    )
    assert (result.reason, result.expired) == ("expired", True), pointer
    assert result.kid == vector["kid"]
    assert result.agent_id == (vector["agent_id"] or None)


class _ResolverDownError(Exception):
    pass


def _resolve_none(_kid: str | None) -> bytes | None:
    return None


def _resolve_down(_kid: str | None) -> bytes | None:
    raise _ResolverDownError


def _verify_recording(
    vector: dict[str, Any], answer: ResolveKey
) -> tuple[list[str | None], Callable[[], SignedUrlResult]]:
    """Return the kids the resolver is asked for, and a call that verifies the row's URL at
    its clock through a resolver that records each kid and then answers with ``answer``."""
    asked: list[str | None] = []

    def resolve_key(kid: str | None) -> bytes | None:
        asked.append(kid)
        return answer(kid)

    def call() -> SignedUrlResult:
        return verify_ed25519_signed_url(
            str(vector["signed_url"]), now=int(vector["now_unix"]), resolve_key=resolve_key
        )

    return asked, call


@pytest.mark.parametrize(("pointer", "vector"), _EXPIRED_ROWS)
def test_signedurl_verify_refuses_an_expired_url_whose_kid_resolves_to_no_key(
    pointer: str, vector: dict[str, Any]
) -> None:
    asked, call = _verify_recording(vector, _resolve_none)
    result = call()
    assert asked == [vector["kid"]], pointer
    assert outcome_of(result.valid, result.reason) == "refused:signature_mismatch"
    assert result.expired is False


@pytest.mark.parametrize(("pointer", "vector"), _EXPIRED_ROWS)
def test_signedurl_verify_raises_when_the_resolver_fails_on_an_expired_url(
    pointer: str, vector: dict[str, Any]
) -> None:
    asked, call = _verify_recording(vector, _resolve_down)
    with pytest.raises(_ResolverDownError):
        call()
    assert asked == [vector["kid"]], pointer


# ---- RFC 9421 GET-PoP verify ----------------------------------------------
def test_pop_vector_file_is_nonempty() -> None:
    assert len(_POP_VECTORS) > 0


def _pop_headers(vector: dict[str, object]) -> dict[str, str]:
    """RFC 9421 PoP headers as the verifier receives them off the wire. An empty
    ``signature_agent``, ``signature_input`` or ``signature`` is a header the request
    does not carry at all."""
    headers = {"x-fora-agent-key": str(vector["presented_key_b64url"])}
    for field, name in (
        ("signature_agent", "signature-agent"),
        ("signature_input", "signature-input"),
        ("signature", "signature"),
    ):
        if vector[field]:
            headers[name] = str(vector[field])
    return headers


def _assert_oracle_verdict(pointer: str, result: PopResult, vector: dict[str, object]) -> None:
    """The outcome and the Accept-Signature value the Go VerifyAgentBinding reached
    for this vector. A row this port lists as an expected failure records only its
    outcome, so its Accept-Signature is not compared."""
    want = expected_outcome(pointer, str(vector["outcome"]))
    assert outcome_of(result.ok, result.reason) == want
    if own_result_applies(pointer):
        expected_accept = vector.get("expected_accept_signature") or None
        assert result.accept_signature == expected_accept


@pytest.mark.parametrize(("pointer", "vector"), cases("pop", _POP_VECTORS))
def test_pop_verify_default_primitive_matches_go_oracle(
    pointer: str, vector: dict[str, object]
) -> None:
    # DEFAULT-primitive path: verify_agent_binding uses its built-in
    # `cryptography` Ed25519 verify. Observes byte-identical verdict on the
    # default path — no injected primitive.
    result = verify_agent_binding(
        method=str(vector["method"]),
        url=str(vector["url"]),
        headers=_pop_headers(vector),
        agent_id=str(vector["agent_id"]),
        now=int(vector["now_unix"]),
    )
    _assert_oracle_verdict(pointer, result, vector)
    # A proof that verifies names the agent's key directory, as its member carries it.
    if result.ok:
        assert result.signature_agent == str(vector["agent_directory"])


@pytest.mark.parametrize(("pointer", "vector"), cases("pop", _POP_VECTORS))
def test_pop_verify_injected_primitive_matches_go_oracle(
    pointer: str, vector: dict[str, object]
) -> None:
    # INJECTED-primitive path: same vectors verified through a caller-supplied
    # Ed25519 verify primitive (the non-default-crypto path). The verdict MUST
    # match the default path — the byte contract is the signature base, not the
    # primitive.
    def injected_verify(pub: bytes, sig: bytes, msg: bytes) -> bool:
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
            return True
        except Exception:
            return False

    result = verify_agent_binding(
        method=str(vector["method"]),
        url=str(vector["url"]),
        headers=_pop_headers(vector),
        agent_id=str(vector["agent_id"]),
        now=int(vector["now_unix"]),
        verify_ed25519=injected_verify,
    )
    _assert_oracle_verdict(pointer, result, vector)


def test_pop_a_covered_component_the_request_cannot_supply_is_refused_with_accept() -> None:
    # A superset proof covering a header the request does not carry cannot have its base
    # rebuilt. The Go oracle answers bad_covered_components with Accept-Signature, and so
    # does this face: the fetcher fixes it by covering what it sends.
    from fora_sdk.pop import POP_ACCEPT_SIGNATURE

    vector = next(v for v in _POP_VECTORS if v["name"] == "superset_authority_first_and_agent_key")
    headers = _pop_headers(vector)
    headers["signature-input"] = str(vector["signature_input"]).replace(
        '"x-fora-agent-key"', '"x-missing-header"'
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
