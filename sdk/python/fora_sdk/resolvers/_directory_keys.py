"""The raw Ed25519 public key a Web Bot Auth key directory entry carries."""

from __future__ import annotations

from typing import TYPE_CHECKING

from fora_sdk.b64 import b64url_decode_strict
from fora_sdk.thumbprint import thumbprint

if TYPE_CHECKING:
    from wire.models import JsonWebKey

_ED25519_PUBLIC_KEY_BYTES = 32


def jwk_ed25519_public_key(key: JsonWebKey) -> bytes | None:
    """The raw Ed25519 public key a directory entry carries, or None when it is not one.

    ``kty``/``crv`` are matched CASE-INSENSITIVELY — a deliberate lenient SDK convention
    (RFC 7517/8037 specify the exact-case "OKP" / "Ed25519"); the three SDKs accept any
    case identically so a case-varying directory resolves the SAME key. ``x`` is
    UNPADDED base64url (RFC 8037); padding and the standard alphabet are refused, as Go's
    ``base64.RawURLEncoding`` refuses them. A key that :func:`fora_sdk.thumbprint` refuses,
    one that is an encoding of a point of low order (``low_order_key``), is not one either,
    so no key resolver matches it and no active-key selector returns it.
    """
    if (key.kty or "").upper() != "OKP" or (key.crv or "").lower() != "ed25519":
        return None
    try:
        raw = b64url_decode_strict(key.x or "")
    except ValueError:
        return None
    if len(raw) != _ED25519_PUBLIC_KEY_BYTES:
        return None
    try:
        thumbprint(raw)
    except ValueError:
        return None
    return raw
