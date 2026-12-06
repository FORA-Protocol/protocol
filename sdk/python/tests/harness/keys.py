"""The key pairs of the cast: ``keys(name)`` and ``keys.from_seed(hex)``."""

from __future__ import annotations

import functools
import hashlib
import json
import threading
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from fora_sdk.b64 import b64url_nopad
from fora_sdk.directory_signature import DirectoryResponseWindow, sign_directory_response
from fora_sdk.thumbprint import thumbprint

# base64url public key -> the seed that signs a directory listing it.
_DIRECTORY_KEYS: dict[str, bytes] = {}
_DIRECTORY_KEYS_LOCK = threading.Lock()

# A window wide enough to contain every test clock.
_DIRECTORY_SIGNATURE_CREATED = 1
_DIRECTORY_SIGNATURE_EXPIRES = 1 << 40


@dataclass(frozen=True)
class KeyPair:
    """An Ed25519 key pair: the seed, the private key, the raw public key, its base64url
    ``x``, its RFC 7638 thumbprint (the WBA keyid) and its public JWK."""

    seed: bytes
    private: Ed25519PrivateKey
    public: bytes
    x: str
    thumbprint: str

    @property
    def jwk(self) -> dict[str, Any]:
        """The public JWK of this key."""
        return {"kty": "OKP", "crv": "Ed25519", "x": self.x}

    def sign(self, message: bytes) -> bytes:
        """The Ed25519 signature of ``message`` under this key."""
        return self.private.sign(message)

    @property
    def signer(self) -> bytes:
        """What a signing parameter of the SDK takes: the seed."""
        return self.seed


def _pair(seed: bytes, *, signs: bool = True) -> KeyPair:
    private = Ed25519PrivateKey.from_private_bytes(seed)
    raw = private.public_key().public_bytes_raw()
    pair = KeyPair(seed, private, raw, b64url_nopad(raw), thumbprint(raw))
    if signs:
        with _DIRECTORY_KEYS_LOCK:
            _DIRECTORY_KEYS[pair.x] = seed
    return pair


@functools.cache
def key_named(name: str) -> KeyPair:
    """The key of the cast member ``name``: seeded from the SHA-256 of the name, so two
    names never share a key."""
    return _pair(hashlib.sha256(name.encode()).digest())


class Keys:
    """The ``keys`` fixture: ``keys("exchange-a")`` is the key pair of that name, and
    ``keys.from_seed(hex)`` the one a corpus row pins. Every key it gives signs a served
    directory that lists it."""

    def __call__(self, name: str) -> KeyPair:
        return key_named(name)

    def unsigned(self, name: str) -> KeyPair:
        """The key pair of the cast member ``name`` that no served directory is signed by,
        though it lists it: a key that published a directory it did not sign."""
        return _pair(hashlib.sha256(b"unsigned:" + name.encode()).digest(), signs=False)

    def from_seed(self, seed_hex: str) -> KeyPair:
        """The key pair of a 32-byte seed in hex: the only place a seed becomes a key."""
        return _pair(bytes.fromhex(seed_hex))


def sign_listed_directory(
    authority: str, body: bytes, window: tuple[int, int] | None = None
) -> dict[str, str]:
    """The signature header fields of the key directory ``body``, signed for ``authority``
    by every listed key a test made through ``keys``. A body that lists no such key, or is
    not a directory at all, has none."""
    created, expires = window or (_DIRECTORY_SIGNATURE_CREATED, _DIRECTORY_SIGNATURE_EXPIRES)
    try:
        listed = [k.get("x") for k in json.loads(body).get("keys") or []]
    except (ValueError, AttributeError, TypeError):
        return {}
    with _DIRECTORY_KEYS_LOCK:
        seeds = [_DIRECTORY_KEYS[x] for x in listed if isinstance(x, str) and x in _DIRECTORY_KEYS]
    if not seeds:
        return {}
    return sign_directory_response(
        authority, body, seeds, DirectoryResponseWindow(created, expires)
    ).headers()
