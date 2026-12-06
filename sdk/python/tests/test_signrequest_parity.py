"""RFC 9421 request SIGN byte-parity (Python side).

The byte oracle is the Go SignRequest (sdk/go/helpers/sign.go) + buildSignatureBase
(sigbase.go); the TS sibling is sdk/ts/tests/sign-request.parity.test.ts over
sdk/ts/core/sign-request.ts, and all three replay the same shared vector file
sdk/go/helpers/testdata/sign-request-vectors.json.

``fora_sdk.httpsig.sign_request(...)`` MUST produce, byte-for-byte, the same signature
base, Signature-Input and Signature the Go oracle emits — and MUST hand back the same
header set a signed request carries, which is what emitted_headers pins. A vector with
``append_only`` was signed through the oracle's append path onto a fresh request, so it
is replayed through ``append_signature``, which must produce the same headers.

``signature_agent`` is the signer's key-directory ORIGIN; the emitted Signature-Agent is
the one-member dictionary ``sig1="<origin>"`` the signature covers.
"""

from __future__ import annotations

import pathlib
from typing import TYPE_CHECKING, Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from harness.corpus import ACCEPTED, GO_TESTDATA, load_vectors
from harness.replay import NONCE_PARAM, vector_headers
from harness.wba01_pending import Wba01Observer, sign_outcome, verify_outcome, wba01_param

from fora_sdk import HttpRequest, SigningTransportOptions, SignOptions
from fora_sdk.b64 import b64url_decode
from fora_sdk.httpsig import append_signature, sign_request, verify_request
from fora_sdk.signing_transport import SigningTransport

#: The shared Go-emitted oracle every port replays.
if TYPE_CHECKING:
    from harness.keys import Keys

_SIGN_REQUEST_VECTORS_PATH = GO_TESTDATA / "sign-request-vectors.json"
_VECTORS = load_vectors(_SIGN_REQUEST_VECTORS_PATH)
# The transport signs every request with a nonce, so it replays only the vectors signed
# with one. The helper tests below replay every vector.
_NONCE_VECTORS = [v for v in _VECTORS if v.get("nonce")]

# The covered set the emitter MUST use: the FORA RPC set and the signature's own
# Signature-Agent member, no conditional component.
_EXPECTED_COVERED = (
    '("@method" "@target-uri" "content-digest" "authorization" "signature-agent";key="sig1")'
)


def test_sign_request_vector_file_is_nonempty() -> None:
    assert len(_VECTORS) > 0


def test_sign_request_vector_file_exists_and_covers_empty_authorization() -> None:
    # The vector set MUST include the empty-authorization bound case — an
    # authorization value of "" that is still covered.
    assert _SIGN_REQUEST_VECTORS_PATH.exists()
    authz_values = {str(v.get("authorization", "MISSING")) for v in _VECTORS}
    assert "" in authz_values, (
        "sign-request-vectors.json must include an empty-authorization bound case"
    )


def _params(face: str, vectors: list[dict[str, Any]]) -> list[object]:
    return [wba01_param(v, "sign-request-vectors", str(v["name"]), face) for v in vectors]


@pytest.mark.parametrize("vector", _params("sign", _NONCE_VECTORS))
def test_sign_outbound_emits_the_header_set_the_oracle_emits(
    vector: dict[str, Any], wba01: Wba01Observer
) -> None:
    """The headers a signed request CARRIES, compared as a whole map.

    Every other assertion in this file says what was SIGNED. ``emitted_headers`` says
    what is SENT, and the two are different claims. A verifier rebuilds the signature
    base from the request it received, so a covered value bound but never sent is not
    bound at all: it reads the covered names off ``signature-input``, finds nothing on
    the wire under one of them, and refuses.

    See docs/design-history.md, "A covered header the peer never receives is not bound".

    Compared as a MAP, not key by key. Membership assertions are what let the defect ship;
    only a whole-set comparison notices the next header to go missing.

    The oracle records a LIST per name because the verifier reads one — it joins repeated
    values with ", " before rebuilding the base. This face returns a dict, which cannot
    hold a duplicate at all, so each value wraps to a one-element list: the shape says
    where a duplicate CAN arise, which is the merge in a transport wrapper, not here.
    """

    created, expires = int(vector["created"]), int(vector["expires"])
    transport = SigningTransport(
        SigningTransportOptions(
            signer_seed=bytes.fromhex(str(vector["signer_seed_hex"])),
            keyid=str(vector["keyid"]),
            signature_agent=str(vector["signature_agent"]),
            window=lambda: (created, expires),
            append_only=bool(vector.get("append_only")),
        )
    )
    method, url = str(vector["method"]), str(vector["url"])
    body, authorization = bytes.fromhex(str(vector["body_hex"])), str(vector["authorization"])
    signed = transport.sign_outbound(method=method, url=url, body=body, authorization=authorization)
    # The transport mints its own random nonce. Its bytes are pinned by signing the same
    # request with the L1 signer under the nonce the transport chose, and the headers of
    # the oracle's row are compared with the nonce taken out of both.
    chosen = NONCE_PARAM.search(signed.headers["signature-input"])
    assert chosen is not None
    sign = append_signature if vector.get("append_only") else sign_request
    l1 = sign(
        HttpRequest(method=method, url=url, body=body, headers={"authorization": authorization}),
        signer_seed=bytes.fromhex(str(vector["signer_seed_hex"])),
        keyid=str(vector["keyid"]),
        options=SignOptions(
            created=created,
            expires=expires,
            signature_agent=str(vector["signature_agent"]),
            nonce=chosen.group(1),
        ),
    )
    assert signed.headers == vector_headers(l1)
    # Keys VERBATIM, never lowercased first. Normalising here would erase the property
    # under test: emitting a covered name in the wrong case is what put the name on the
    # wire twice and broke the merge, and a gate that folds the case cannot see it.
    emitted = {name: [value] for name, value in signed.headers.items()}
    wba01.observe(sign_outcome(signed.headers["signature-agent"]))
    oracle = vector["emitted_headers"]
    assert emitted.keys() == oracle.keys()
    for name in emitted.keys() - {"signature-input", "signature"}:
        assert emitted[name] == oracle[name]
    assert [NONCE_PARAM.sub("", v) for v in emitted["signature-input"]] == [
        NONCE_PARAM.sub("", v) for v in oracle["signature-input"]
    ]


@pytest.mark.parametrize("vector", _params("sign", _VECTORS))
def test_sign_request_produces_byte_identical_signature(
    vector: dict[str, Any], wba01: Wba01Observer
) -> None:
    # Enumerated fixed request: method, absolute URL,
    # body→content-digest, authorization value, created, expires. created/expires
    # are INJECTED (L1-pure, no wall clock).
    seed = bytes.fromhex(str(vector["signer_seed_hex"]))
    body = bytes.fromhex(str(vector["body_hex"]))

    sign = append_signature if vector.get("append_only") else sign_request
    request = HttpRequest(
        method=str(vector["method"]),
        url=str(vector["url"]),
        body=body,
        headers={"authorization": str(vector["authorization"])},
    )
    options = SignOptions(
        created=int(vector["created"]),
        expires=int(vector["expires"]),
        signature_agent=str(vector.get("signature_agent", "")),
        nonce=str(vector.get("nonce", "")),
    )
    result = sign(request, signer_seed=seed, keyid=str(vector["keyid"]), options=options)
    wba01.observe(sign_outcome(result.signature_agent))

    # Full signature base is byte-identical to the Go oracle.
    assert result.signature_base == str(vector["signature_base"])
    # Covered set is exactly the FORA RPC set and the signer's own member.
    assert _EXPECTED_COVERED in result.signature_input
    # Signature-Input, Signature and Signature-Agent are byte-identical.
    assert result.signature_input == str(vector["signature_input"])
    assert result.signature == str(vector["signature"])
    emitted = vector["emitted_headers"]
    assert [result.signature_agent] == emitted["signature-agent"]
    assert vector["outcome"] == ACCEPTED


@pytest.mark.parametrize("vector", _params("verify", _VECTORS))
def test_sign_request_roundtrips_through_verify(
    vector: dict[str, Any], wba01: Wba01Observer, keys: Keys
) -> None:
    # Each vector round-trips: verify the recorded headers at a pinned `now`
    # inside the created/expires window against the recorded public key.
    pub = b64url_decode(str(vector["pubkey_b64url"]))
    body = bytes.fromhex(str(vector["body_hex"]))
    now = (int(vector["created"]) + int(vector["expires"])) // 2

    # Sanity: the recorded pubkey matches the recorded seed (guards a mis-authored
    # vector without reaching past the public surface).
    derived = keys.from_seed(str(vector["signer_seed_hex"])).public
    assert derived == pub
    Ed25519PublicKey.from_public_bytes(pub)  # well-formed key

    result = verify_request(
        HttpRequest(
            method=str(vector["method"]),
            url=str(vector["url"]),
            body=body,
            headers={
                "signature-input": str(vector["signature_input"]),
                "signature": str(vector["signature"]),
                "content-digest": str(vector["content_digest"]),
                "authorization": str(vector["authorization"]),
                "signature-agent": str(vector["emitted_headers"]["signature-agent"][0]),
            },
        ),
        pubkey=pub,
        now=now,
    )
    wba01.observe(verify_outcome(result.valid, result.reason))
    assert result.valid is True
    # The verdict names the directory the covered member names: the signer's origin.
    assert result.signature_agent == str(vector["signature_agent"])


def test_sign_request_vectors_live_under_shared_go_testdata() -> None:
    # Guard the Core Invariant: the oracle is the SHARED Go emitter output, not a
    # copied app fixture.
    assert _SIGN_REQUEST_VECTORS_PATH.parent == pathlib.Path(GO_TESTDATA)
