"""Thumbprint parity (Python side).

Mirrors the sdk/ts sibling sdk/ts/tests/thumbprint.parity.test.ts in pytest.

sdk/python `fora_sdk.thumbprint(pubkey)` MUST reproduce, byte-for-byte, the
RFC 7638 JWK Thumbprint the sdk/go oracle emits. The shared vectors at
sdk/go/helpers/testdata/thumbprint-vectors.json are the cross-language guard:
each entry is a base64url-no-pad raw 32-byte Ed25519 public key and its expected
base64url-no-pad thumbprint (= base64url(SHA-256(canonical JWK))), or a refusal of
a key that encodes a point of low order. The canonical
JWK is `{"crv":"Ed25519","kty":"OKP","x":"<b64url-nopad(pubkey)>"}` with members
in lexicographic order, no whitespace. The last vector uses the RFC 8032
Ed25519 test-vector public key.
"""

from __future__ import annotations

from typing import Any

import pytest
from harness.corpus import (
    GO_TESTDATA,
    expected_outcome,
    load_json,
    own_result_applies,
    refusal_outcome,
)

from fora_sdk import RefusalError
from fora_sdk.b64 import b64url_decode
from fora_sdk.thumbprint import thumbprint

_VECTORS = load_json(GO_TESTDATA / "thumbprint-vectors.json")["vectors"]


def test_thumbprint_vector_file_is_nonempty() -> None:
    assert len(_VECTORS) > 0


@pytest.mark.corpus("thumbprint")
def test_thumbprint_matches_go_oracle(pointer: str, row: dict[str, Any]) -> None:
    pub = b64url_decode(row["public_key_b64url"])
    assert len(pub) == 32
    got, refusal = None, None
    try:
        got = thumbprint(pub)
    except RefusalError as exc:
        refusal = exc
    assert refusal_outcome(refusal) == expected_outcome(pointer, row["outcome"])
    if refusal is None and own_result_applies(pointer):
        assert got == row["thumbprint"]
