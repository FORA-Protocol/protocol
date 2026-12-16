"""RFC 7638 JWK Thumbprint of an Ed25519 public key (reference-implementation ADR-013 D4).

It started as the agent-side implementation a FORA service used before this SDK
existed.
The agent's RFC 9421 ``keyid`` on a bound retrieval GET is this thumbprint (Web
Bot Auth), and it MUST equal the ``agent_id`` the Exchange embedded in the URL —
so this function has to produce byte-identical output to the sdk/go oracle
(``helpers.Thumbprint``, go-jose ``JSONWebKey.Thumbprint``) and the sdk/ts edge.
All three are pinned to the shared testdata/thumbprint-vectors.json.

The canonical JWK is fixed by RFC 7638 §3.2 for OKP keys —
``{"crv":"Ed25519","kty":"OKP","x":"<base64url-nopad(pubkey)>"}``, members in
lexicographic order, no whitespace — and the thumbprint is
``base64url-nopad(SHA-256(canonical JWK))``. The literal JWK string below is the
cross-language byte contract; the source-guard test pins it.
"""

from __future__ import annotations

import hashlib

from .b64 import b64url_nopad
from .refusal import TokenRefusalError

_ED25519_PUBLIC_KEY_BYTES = 32

_FF30 = "ff" * 30

# The encodings of the Ed25519 points of low order, canonical and not: the set go-jose
# v4.1.9 refuses as a key (weakEd25519PublicKeys in its jwk.go), through which the Go
# SDK's helpers.Thumbprint refuses one. cryptography, the library this SDK verifies
# Ed25519 with, has no test for a point of low order, so the set is written here.
_LOW_ORDER_KEYS = frozenset(
    bytes.fromhex(h)
    for h in (
        "00" * 32,
        "00" * 31 + "80",
        "01" + "00" * 31,
        "01" + "00" * 30 + "80",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "ec" + _FF30 + "7f",
        "ec" + _FF30 + "ff",
        "ed" + _FF30 + "7f",
        "ed" + _FF30 + "ff",
        "ee" + _FF30 + "7f",
        "ee" + _FF30 + "ff",
    )
)


class _LowOrderKeyError(TokenRefusalError, ValueError):
    """An Ed25519 public key that is an encoding of a point of low order."""

    fixed_reason = "low_order_key"


def thumbprint(public_key: bytes) -> str:
    """Return the base64url-no-pad RFC 7638 thumbprint of a raw Ed25519 key.

    Raises ``ValueError`` when ``public_key`` is not 32 bytes, and refuses a key that is
    an encoding of a point of low order with a :class:`fora_sdk.RefusalError` whose
    reason is ``low_order_key`` (also a ``ValueError``), as the Go SDK does; the
    authentication page's Key Directory section states why such a key is never valid.
    """
    if len(public_key) != _ED25519_PUBLIC_KEY_BYTES:
        msg = f"thumbprint: public key must be {_ED25519_PUBLIC_KEY_BYTES} bytes"
        raise ValueError(msg)
    if public_key in _LOW_ORDER_KEYS:
        raise _LowOrderKeyError("thumbprint: the public key is an encoding of a point of low order")
    x = b64url_nopad(public_key)
    canonical = '{"crv":"Ed25519","kty":"OKP","x":"' + x + '"}'
    digest = hashlib.sha256(canonical.encode()).digest()
    return b64url_nopad(digest)
