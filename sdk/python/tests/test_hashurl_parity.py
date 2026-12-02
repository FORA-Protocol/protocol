"""HashURL parity (Python side).

Mirrors the sdk/ts sibling sdk/ts/tests/hashurl.parity.test.ts.

``fora_sdk.hashurl.hash_url`` MUST reproduce the sdk/go oracle: SHA-256 over the
VERBATIM URL bytes (opaque bytes, no WHATWG renormalization), returning the raw
32-byte digest (the transaction_log.signed_url_hash). The shared vectors at
sdk/go/helpers/testdata/hashurl-vectors.json carry {name, url, sha256_hex,
outcome}. The Python face is sync (hashlib); the vector encodes the digest as hex.
"""

from __future__ import annotations

from typing import Any

import pytest
from conftest import GO_TESTDATA, load_json
from corpus_harness import ACCEPTED, cases, expected_outcome

from fora_sdk.hashurl import hash_url

_VECTORS = load_json(GO_TESTDATA / "hashurl-vectors.json")["vectors"]


def test_hashurl_vector_set_nonempty() -> None:
    assert len(_VECTORS) > 0


@pytest.mark.parametrize(("pointer", "vector"), cases("hashurl", _VECTORS))
def test_hash_url_matches_go_oracle(pointer: str, vector: dict[str, Any]) -> None:
    digest = hash_url(vector["url"])
    # hash_url digests any string and refuses none: returning is its accepted outcome.
    assert expected_outcome(pointer, vector["outcome"]) == ACCEPTED
    assert len(digest) == 32
    assert digest.hex() == vector["sha256_hex"]
