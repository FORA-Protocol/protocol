"""Which keys of a Web Bot Auth key directory signed the response it was served with.

A key directory must be signed by the keys it lists, so a reader hands out only the
listed Ed25519 keys whose response signature verifies against the authority the
directory was fetched from. Both faces of :mod:`fora_sdk.resolvers.documents` read a
directory through this check: the public reader refuses a directory with an unsigned
key, and the resolvers' lenient read drops it.
"""

from __future__ import annotations

import urllib.parse
from typing import TYPE_CHECKING

from fora_sdk._hostref import DEFAULT_PORTS
from fora_sdk.b64 import b64url_decode_strict
from fora_sdk.directory_signature import verify_directory_response
from fora_sdk.thumbprint import thumbprint

if TYPE_CHECKING:
    from wire.models import JsonWebKey, WBAFile

    from fora_sdk.resolvers._fetch import Fetched

_ED25519_PUBLIC_KEY_BYTES = 32


def jwk_ed25519_public_key(key: JsonWebKey) -> bytes | None:
    """The raw Ed25519 public key a directory entry carries, or None when it is not one.

    ``kty``/``crv`` are matched CASE-INSENSITIVELY — a deliberate lenient SDK convention
    (RFC 7517/8037 specify the exact-case "OKP" / "Ed25519"); the three SDKs accept any
    case identically so a case-varying directory resolves the SAME key. ``x`` is
    UNPADDED base64url (RFC 8037); padding and the standard alphabet are refused, as Go's
    ``base64.RawURLEncoding`` refuses them.
    """
    if (key.kty or "").upper() != "OKP" or (key.crv or "").lower() != "ed25519":
        return None
    try:
        raw = b64url_decode_strict(key.x or "")
    except ValueError:
        return None
    if len(raw) != _ED25519_PUBLIC_KEY_BYTES:
        return None
    return raw


def request_authority(url: str) -> str:
    """The RFC 9421 ``@authority`` of a fetch of ``url``: the host, lowercased, with the
    port only when it is not the scheme's default, an IPv6 literal in brackets."""
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    if host == "":
        raise ValueError(f"cannot derive the authority of {url!r}")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"cannot derive the authority of {url!r}") from exc
    if ":" in host:
        host = f"[{host}]"
    if port is None or str(port) == DEFAULT_PORTS.get(parts.scheme):
        return host
    return f"{host}:{port}"


def signed_directory_keys(fetched: Fetched, file: WBAFile, now: int) -> WBAFile:
    """A copy of ``file`` listing only the keys whose response signature verifies,
    checked against the authority ``fetched`` was fetched from.

    A key that is not an Ed25519 key cannot sign and is dropped with the rest. A
    directory listing no key has nothing to sign and is returned as it is. Raises
    ``ValueError`` for a response listing keys that cannot be checked at all: a
    Content-Digest that does not match the body, or no response signature.
    """
    keys = file.keys or []
    if not keys:
        return file
    authority = request_authority(fetched.url)
    pubs = [pub for pub in (jwk_ed25519_public_key(k) for k in keys) if pub is not None]
    verified = verify_directory_response(authority, fetched.headers, fetched.body, pubs, now)
    kept = [
        k
        for k in keys
        if (pub := jwk_ed25519_public_key(k)) is not None and thumbprint(pub) in verified
    ]
    return file.model_copy(update={"keys": kept})
