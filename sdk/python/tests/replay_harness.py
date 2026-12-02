"""What the Python signing and verify replays share, so each exists once.

``ed25519_identity`` is the keyid and public key of a test seed. ``MemoryReplayStore``
is the replay store a verifier test passes in, which records the TTL of each entry.
``RecordingResolver`` is the key resolver a server face is driven with, which records
where it was asked to look. ``RecordingKeyResolver`` is the signed-URL key resolver that
records each kid it is asked for, and ``verify_signedurl_row`` verifies a signed-URL
corpus row at a clock through it. ``verify_vector_headers`` is the header bag a verify vector
describes. ``row_refusal`` is the refusal token a corpus row's outcome records.
``identity_of`` and ``key_directory_of`` are the identity and the key directory URL an
accepted verdict names. ``signed_offer`` is an Exchange-signed offer and the key that
verifies it, for the client suites.

The served-directory origin the resolver suites read is in ``resolvers_harness``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from fora_sdk.b64 import b64url_decode
from fora_sdk.core import sign_offer_jcs
from fora_sdk.resolvers import wba_directory_url
from fora_sdk.signedurl import ResolveKey, SignedUrlResult, verify_ed25519_signed_url
from fora_sdk.thumbprint import thumbprint

if TYPE_CHECKING:
    from collections.abc import Mapping


def ed25519_identity(seed: bytes) -> tuple[str, bytes]:
    """The RFC 7638 thumbprint keyid and the raw public key of a 32-byte Ed25519 seed."""
    pub = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    return thumbprint(pub), pub


class MemoryReplayStore:
    """An in-test replay store the SDK's verifiers orchestrate over (seen_nonce, then
    seen_or_add). The SDK ships no default store, so replay state lives here. It never
    forgets, and ``seen`` records the TTL each entry was added with."""

    def __init__(self) -> None:
        self.seen: dict[str, int] = {}

    def seen_nonce(self, nonce: str) -> bool:
        return nonce in self.seen

    def seen_or_add(self, nonce: str, ttl_seconds: int) -> bool:
        if nonce in self.seen:
            return True
        self.seen[nonce] = ttl_seconds
        return False


class RecordingKeyResolver:
    """A signed-URL key resolver that records each kid it is asked for in ``asked``, then
    returns what ``answer`` returns for it, or raises what ``answer`` raises."""

    def __init__(self, answer: ResolveKey) -> None:
        self.asked: list[str | None] = []
        self._answer = answer

    def __call__(self, kid: str | None) -> bytes | None:
        self.asked.append(kid)
        return self._answer(kid)


def verify_signedurl_row(row: Mapping[str, Any], now: int) -> SignedUrlResult:
    """Return ``verify_ed25519_signed_url`` of the row's URL at ``now``, through a
    ``RecordingKeyResolver`` that answers the row's key for the row's kid."""
    pub = b64url_decode(str(row["pub_b64url"]))
    kid = row["kid"]
    resolver = RecordingKeyResolver(lambda claimed: pub if claimed == kid else None)
    return verify_ed25519_signed_url(str(row["signed_url"]), now=now, resolve_key=resolver)


def row_refusal(row: dict[str, Any]) -> str:
    """The refusal token a corpus row's ``outcome`` records: "" for ``accepted``, the
    token for ``refused:<token>``. ADR-002 holds the format."""
    outcome = str(row["outcome"])
    if outcome == "accepted":
        return ""
    token = outcome.removeprefix("refused:")
    assert outcome.startswith("refused:") and token, outcome
    return token


class _Verdict(Protocol):
    """What an accepted verdict reports: the origin of the key directory it names."""

    @property
    def signature_agent(self) -> str | None: ...


def identity_of(verdict: _Verdict) -> str:
    """The identity an accepted verdict proves: the host of its Signature-Agent origin."""
    return urlsplit(str(verdict.signature_agent)).netloc


def key_directory_of(verdict: _Verdict) -> str:
    """The key directory URL an accepted verdict names.

    Computed from the verdict's ``signature_agent`` origin: the Python verdicts carry no
    key directory field until the port adds one, and then this one function changes to
    read it; its callers pass the verdict.
    """
    return wba_directory_url("https", identity_of(verdict))


class RecordingResolver:
    """A KeyResolver that records every (directory, keyid) it was asked to resolve.

    The injected-boundary probe: the server face MUST resolve keys ONLY through this
    holder, so the recorded calls prove no key was read out-of-band, and the recorded
    directory proves the key was looked up where the signature's member points.

    ``keys`` answers a keyid in any directory. ``by_directory`` answers a keyid only in
    the directory it is published in, as a multi-signature chain's hops need.
    """

    def __init__(
        self,
        keys: Mapping[str, bytes] | None = None,
        *,
        by_directory: Mapping[tuple[str, str], bytes] | None = None,
    ) -> None:
        assert not (keys and by_directory), "pass keys or by_directory, not both"
        self._keys = dict(keys or {})
        self._by_directory = dict(by_directory or {})
        self.calls: list[tuple[str, str | None]] = []

    def resolve(self, keyid: str | None, directory: str) -> bytes | None:
        self.calls.append((directory, keyid))
        if keyid is None:
            return None
        if self._by_directory:
            return self._by_directory.get((directory, keyid))
        return self._keys.get(keyid)


def verify_vector_headers(v: Mapping[str, Any]) -> dict[str, str]:
    """The header bag a single-signature verify vector describes.

    The base five come from the scalar columns, and ``entitlement``, when the vector
    carries one, as X-Entitlement-Token; then a name in ``omit_headers`` is dropped,
    so the face sees a covered name with no field line rather than an empty one; and
    each ``extra_headers`` line is added AFTER the base ones, spelled in another case so
    the mapping holds both, which makes the join order the order the oracle added them.
    The ``repeated_field_lines_*`` rows test exactly that order, so every replay builds
    the bag here.
    """
    headers = {
        "content-digest": str(v["content_digest"]),
        "signature-input": str(v["signature_input"]),
        "signature": str(v["signature"]),
        "authorization": str(v["authorization"]),
        "signature-agent": str(v["signature_agent"]),
    }
    if v.get("entitlement"):
        headers["x-entitlement-token"] = str(v["entitlement"])
    for name in v.get("omit_headers") or []:
        headers.pop(str(name).lower(), None)
    for name, value in (v.get("extra_headers") or {}).items():
        headers[str(name)] = str(value)
    return headers


def signed_offer(exchange: str = "exchange.test", **fields: Any) -> tuple[dict[str, Any], bytes]:
    """A signed offer, with any further fields given, plus the raw public key that verifies it."""
    seed = bytes([7]) * 32
    offer: dict[str, Any] = {
        "offer_id": "offer-1",
        "exchange": exchange,
        "expires_at": "2099-01-01T00:00:00Z",
        **fields,
    }
    signature, algorithm = sign_offer_jcs(seed=seed, offer=offer)
    public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    return {**offer, "signature": signature, "signature_algorithm": algorithm}, public
