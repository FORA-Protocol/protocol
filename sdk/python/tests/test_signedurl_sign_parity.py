"""sdk/python signed-URL SIGN byte-parity against the Go oracle.

Mirror of the sdk/ts sibling sdk/ts/tests/signedurl-sign.parity.test.ts.

Under the 3-SDKs=3-SDKs decision a Python Exchange must MINT signed delivery URLs,
not only verify them. This suite pins the Python sign face byte-identical to the Go
oracle (helpers.SignURLEd25519): re-signing a vector's SOURCE url under its signer
seed MUST reproduce the Go-emitted ``signed_url`` STRING exactly.

THE CONTRACT UNDER TEST: the signature covers
``GET\\n<url>`` as OPAQUE URL BYTES. Neither signer nor verifier re-normalizes
scheme/host/path — the ONLY permitted transform is deterministic query handling
(add exp/kid/agent_id, remove sig, sort query).
"""

from __future__ import annotations

from typing import Any

import pytest
from harness.corpus import ACCEPTED, GO_TESTDATA, applying, load_rows

from fora_sdk.signedurl import sign_ed25519_signed_url

_SIGNEDURL_VECTORS = load_rows(GO_TESTDATA / "signedurl-vectors.json")

# The tricky-URL vectors the corpus must carry — the cases that expose the
# host-lowercasing / port-stripping / path-escaping divergence. The suite fails when
# one is missing.
_REQUIRED_TRICKY_VECTORS = {
    "tricky_mixed_case_host",
    "tricky_explicit_default_port",
    "tricky_space_in_path",
    "tricky_percent_in_path",
}


def test_signedurl_vector_file_is_nonempty() -> None:
    assert len(_SIGNEDURL_VECTORS) > 0


def test_tricky_url_vectors_that_expose_the_divergence_exist() -> None:
    # Mixed-case host, explicit :443, space/percent in the PATH.
    names = {str(v["name"]) for v in _SIGNEDURL_VECTORS}
    assert names >= _REQUIRED_TRICKY_VECTORS


_POSITIVE = applying("signedurl", lambda outcome: outcome == ACCEPTED)


@pytest.mark.corpus("signedurl", where=_POSITIVE)
def test_signedurl_sign_matches_go_oracle_string(pointer: str, row: dict[str, Any]) -> None:
    # POSITIVE parity: re-sign the vector's SOURCE under its signer seed; the
    # emitted STRING must be byte-identical to the oracle's signed_url.
    seed = bytes.fromhex(str(row["signer_seed_hex"]))
    emitted = sign_ed25519_signed_url(
        str(row["source_url"]),
        seed=seed,
        kid=str(row["kid"]),
        agent_id=str(row["agent_id"]),
        exp=int(row["exp_unix"]),
    )
    assert emitted == str(row["signed_url"]), pointer


@pytest.mark.corpus("signedurl", where=_POSITIVE)
def test_signedurl_sign_under_wrong_seed_does_not_match(pointer: str, row: dict[str, Any]) -> None:
    # NEGATIVE (Testing Doctrine point 10): re-signing the SAME source under the
    # WRONG seed MUST NOT reproduce the genuine signed_url — different key, different
    # deterministic signature, different string.
    wrong_seed = bytes([0] * 31 + [1])
    emitted = sign_ed25519_signed_url(
        str(row["source_url"]),
        seed=wrong_seed,
        kid=str(row["kid"]),
        agent_id=str(row["agent_id"]),
        exp=int(row["exp_unix"]),
    )
    assert emitted != str(row["signed_url"]), pointer
