"""The reads every key set shares: the one split of a JWK Set as served, and the one JWK
decoder of a key set entry and the raw Ed25519 public key it carries."""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError
from pydantic_core import from_json
from wire.models import JsonWebKey

from fora_sdk.b64 import b64url_decode_strict
from fora_sdk.resolvers.errors import _DocumentUnavailableError
from fora_sdk.thumbprint import thumbprint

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


def decode_jwk(entry: object) -> tuple[JsonWebKey, bytes] | None:
    """One key of a JWK Set as served, decoded as a ``JsonWebKey`` (unknown members
    ignored) and its public key through :func:`jwk_ed25519_public_key`, or None when
    either refuses it. Every reader that takes a set's keys one at a time decodes each
    through it, so one key that does not decode, such as one whose ``x`` is not a string,
    or that the decoder refuses is that key's failure and not the set's."""
    try:
        key = JsonWebKey.model_validate(entry)
    except ValidationError:
        return None
    raw = jwk_ed25519_public_key(key)
    return None if raw is None else (key, raw)


def split_key_set(body: bytes, url: str) -> tuple[dict[str, Any], list[object]]:
    """Split a JWK Set as served: its members other than ``keys``, for the reader to decode
    as its message, and its keys raw, one at a time, for the reader to decide each key on
    its own. Every key set read shares it, the WBA directory read and the JWK Set read, as
    Go's ``decodeKeySet`` is shared.

    The body is parsed by pydantic-core, as a ``model_validate_json`` would parse it: a
    nesting deeper than its limit, a byte order mark and ``NaN`` are refusals, not a
    ``RecursionError`` or a value Go would not read. A body that is not a JSON object, or a
    ``keys`` member that is not an array, is not a key set: ``_DocumentUnavailableError``,
    so none of its keys counts.
    """
    try:
        members = from_json(body, allow_inf_nan=False)
    except ValueError as exc:
        raise _DocumentUnavailableError(f"decode {url}") from exc
    if not isinstance(members, dict):
        raise _DocumentUnavailableError(f"decode {url}: the body is not a JSON object")
    keys = members.pop("keys", None)
    if keys is None:
        return members, []
    if not isinstance(keys, list):
        raise _DocumentUnavailableError(f"decode {url} keys: not an array")
    return members, keys
