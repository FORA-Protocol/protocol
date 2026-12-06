"""Key-directory response signatures (WG-00 §5.5, Appendix B.1) — Python replay of the
Go oracle's directory-response-vectors.json.

A key directory's response is signed once per key it lists, covering
``"@authority";req`` and ``content-digest`` with
``tag="http-message-signatures-directory"``. ``verify_directory_response`` must return,
for every vector, exactly the thumbprints the oracle verified — or raise the error the
oracle raised — and ``sign_directory_response`` must re-sign the vectors whose signer
seeds are recorded byte for byte, the authentication page's example among them. A vector
that states ``expected_base`` (the Web Bot Auth draft -01's own Appendix E.2.3 response)
must also have that base rebuilt byte for byte, by the function the verifier builds it
with.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from harness.corpus import GO_TESTDATA, load_json, row_named
from harness.replay import vector_headers

import fora_sdk
from fora_sdk._sigbase import parse_all_signatures
from fora_sdk.b64 import b64url_decode_strict
from fora_sdk.directory_signature import (
    DirectoryResponseDigestError,
    DirectoryResponseUnsignedError,
    _base_for,
    sign_directory_response,
    verify_directory_response,
)
from fora_sdk.wba import SignatureLifetimeError

if TYPE_CHECKING:
    from harness.keys import Keys

_VECTORS = load_json(GO_TESTDATA / "directory-response-vectors.json")["vectors"]

#: The vectors signed, as recorded, by the seeds they carry for the authority they
#: name. Every other vector was edited after signing, or — for
#: signed_for_another_authority — signed for an authority it does not record.
_RESIGNABLE = [
    "doc_directory_example",
    "two_keys_both_signed",
    "two_keys_one_signed",
    "expired",
    "created_in_the_future",
    "key_not_listed",
]

_ERRORS: dict[str, type[Exception]] = {
    "digest_mismatch": DirectoryResponseDigestError,
    "unsigned": DirectoryResponseUnsignedError,
}


def test_the_corpus_covers_every_case() -> None:
    names = {v["name"] for v in _VECTORS}
    assert (
        set(_RESIGNABLE)
        | {
            "signed_for_another_authority",
            "body_changed",
            "unsigned",
            "wrong_tag",
            "no_authority_covered",
            # A response signature with no alg verifies, the draft's own Appendix E.2.3
            # among them; an empty alg and another algorithm verify no key.
            "no_alg",
            "empty_alg",
            "unsupported_alg",
            "e2_3_signed_directory_response",
        }
        <= names
    )


@pytest.mark.corpus("directory-response")
def test_verify_directory_response_matches_the_oracle(pointer: str, row: dict[str, Any]) -> None:
    if "expected_base" in row:
        first = parse_all_signatures(vector_headers(row))[0][0]
        assert _base_for(row["authority"], row["content_digest"], first) == row["expected_base"]
    keys = [b64url_decode_strict(k) for k in row["keys"]]

    def verify() -> set[str]:
        return verify_directory_response(
            row["authority"], vector_headers(row), row["body"].encode(), keys, row["now"]
        )

    if row["expected_error"]:
        with pytest.raises(_ERRORS[row["expected_error"]]):
            verify()
        return
    assert sorted(verify()) == row["expected_verified"], pointer


@pytest.mark.corpus("directory-response", where=lambda row: row["name"] in _RESIGNABLE)
def test_sign_directory_response_reproduces_the_oracle(pointer: str, row: dict[str, Any]) -> None:
    signed = sign_directory_response(
        row["authority"],
        row["body"].encode(),
        [bytes.fromhex(seed) for seed in row["signer_seeds_hex"]],
        fora_sdk.DirectoryResponseWindow(row["created"], row["expires"]),
    )
    assert signed.content_digest == row["content_digest"]
    assert signed.signature_input == row["signature_input"]
    assert signed.signature == row["signature"], pointer


def test_a_response_signed_for_one_authority_does_not_verify_under_another() -> None:
    v = row_named(_VECTORS, "doc_directory_example")
    keys = [b64url_decode_strict(k) for k in v["keys"]]
    assert verify_directory_response(
        v["authority"], vector_headers(v), v["body"].encode(), keys, v["now"]
    )
    assert not verify_directory_response(
        "other.example", vector_headers(v), v["body"].encode(), keys, v["now"]
    )


def test_a_publisher_signs_the_directory_it_builds(keys: Keys) -> None:
    # The identity helpers' usage: build the directory with directory_document, sign the
    # exact body with every listed key, serve the three headers with it.
    first, first_id = fora_sdk.generate_key()
    second, second_id = fora_sdk.generate_key()
    body = json.dumps(
        fora_sdk.directory_document([first.public_key(), second.public_key()])
    ).encode()
    seeds = [first.private_bytes_raw(), second.private_bytes_raw()]

    signed = fora_sdk.sign_directory_response(
        "agent.example", body, seeds, fora_sdk.DirectoryResponseWindow(100, 200)
    )

    listed = [keys.from_seed(seed.hex()).public for seed in seeds]
    verified = fora_sdk.verify_directory_response(
        "agent.example", signed.headers(), body, listed, 150
    )
    assert verified == {first_id, second_id}


@pytest.mark.parametrize(
    ("authority", "seeds", "created", "expires", "error"),
    [
        ("", [bytes(32)], 1, 2, ValueError),
        ("agent.example", [], 1, 2, ValueError),
        ("agent.example", [bytes(32)], 0, 2, SignatureLifetimeError),
        ("agent.example", [bytes(32)], 2, 2, SignatureLifetimeError),
    ],
    ids=["no_authority", "no_signer", "no_created", "empty_window"],
)
def test_sign_directory_response_refuses_what_it_cannot_sign(
    authority: str, seeds: list[bytes], created: int, expires: int, error: type[Exception]
) -> None:
    window = fora_sdk.DirectoryResponseWindow(created, expires)
    with pytest.raises(error):
        sign_directory_response(authority, b"{}", seeds, window)


def test_a_signature_by_a_key_the_body_does_not_list_verifies_nothing(keys: Keys) -> None:
    lister, stranger = keys("lister"), keys("stranger")
    signed = sign_directory_response(
        "agent.example", b"{}", [stranger.seed], fora_sdk.DirectoryResponseWindow(1, 9)
    )
    listed = [lister.public]
    assert verify_directory_response("agent.example", signed.headers(), b"{}", listed, 5) == set()
