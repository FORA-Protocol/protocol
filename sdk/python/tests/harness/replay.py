"""What a replay injects into the SDK's public faces, and the checks it makes."""

from __future__ import annotations

import re
import threading
from dataclasses import asdict
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import urlsplit

import pytest

from fora_sdk import WBAKeyResolverOptions, refusal_reason
from fora_sdk.b64 import b64url_decode
from fora_sdk.errordetail import REASON_FIELDS, reason
from fora_sdk.httpsig import SignedRequest
from fora_sdk.resolvers import (
    CachedOfferKeyResolver,
    WBAKeyResolver,
    guarded_client,
    wba_directory_url,
)
from fora_sdk.signedurl import ResolveKey, SignedUrlResult, verify_ed25519_signed_url

from .corpus import ACCEPTED, outcome_of

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from datetime import datetime

    from wire.models import ErrorDetail

    from .keys import KeyPair
    from .origin import Origin


#: The ``nonce`` parameter of a Signature-Input value; group 1 is the nonce.
NONCE_PARAM = re.compile(r';nonce="([^"]*)"')
_CREATED_PARAM = re.compile(r";created=(\d+)")
_EXPIRES_PARAM = re.compile(r";expires=(\d+)")


def signature_window(signature_input: str) -> tuple[int, int]:
    """The ``created`` and the ``expires`` a Signature-Input value declares."""
    created = _CREATED_PARAM.search(signature_input)
    expires = _EXPIRES_PARAM.search(signature_input)
    assert created is not None, f"no created in {signature_input!r}"
    assert expires is not None, f"no expires in {signature_input!r}"
    return int(created.group(1)), int(expires.group(1))


class RecordingResolver:
    """A key resolver that records every ``(directory, keyid)`` it is asked for.

    A key is listed under ``(directory, keyid)`` and is found only in that directory, so
    a signature resolved through the wrong Signature-Agent member finds no key. A key
    listed under ``(None, keyid)`` is found in any directory.
    """

    def __init__(self, keys: Mapping[tuple[str | None, str], bytes]) -> None:
        self._keys = dict(keys)
        self.calls: list[tuple[str, str | None]] = []

    def resolve(self, keyid: str | None, directory: str) -> bytes | None:
        self.calls.append((directory, keyid))
        if keyid is None:
            return None
        return self._keys.get((directory, keyid), self._keys.get((None, keyid)))


class MemoryReplayStore:
    """A replay store held in memory: a nonce is seen once it has been added, and stays
    seen for the life of the store. ``seen`` records the TTL each entry was added with. Safe
    to share between the threads of a peer."""

    def __init__(self) -> None:
        self.seen: dict[str, int] = {}
        self._lock = threading.Lock()

    def seen_nonce(self, nonce: str) -> bool:
        with self._lock:
            return nonce in self.seen

    def seen_or_add(self, nonce: str, ttl_seconds: int) -> bool:
        with self._lock:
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


def verify_signedurl_under(url: str, kid: str, pub: bytes, now: int) -> SignedUrlResult:
    """Return ``verify_ed25519_signed_url`` of ``url`` at ``now``, through a
    ``RecordingKeyResolver`` that answers ``pub`` for ``kid`` and nothing else."""
    resolver = RecordingKeyResolver(lambda claimed: pub if claimed == kid else None)
    return verify_ed25519_signed_url(url, now=now, resolve_key=resolver)


def verify_signedurl_row(row: Mapping[str, Any], now: int) -> SignedUrlResult:
    """Return ``verify_signedurl_under`` of the row's URL, kid and key at ``now``."""
    return verify_signedurl_under(
        str(row["signed_url"]), str(row["kid"]), b64url_decode(str(row["pub_b64url"])), now
    )


#: Each base header of a signed message, and the vector column it is read from.
_BASE_HEADERS = {
    "content-digest": "content_digest",
    "signature-input": "signature_input",
    "signature": "signature",
    "authorization": "authorization",
    "signature-agent": "signature_agent",
}


def vector_headers(
    vector: Mapping[str, Any] | SignedRequest, signature_agent: str | None = None
) -> dict[str, str]:
    """The header bag a signed-message vector, or a ``SignedRequest``, describes.

    A base header is present when the vector has its column, with ``signature_agent`` in
    place of the ``signature_agent`` column when given. An ``entitlement`` column adds an
    X-Entitlement-Token header. ``omit_headers`` then drops names, so the face sees a
    covered name with no field line rather than an empty one, and ``extra_headers`` adds
    field lines spelled in another case, after the base ones, so the join order matches
    the order the oracle added them.
    """
    columns = asdict(vector) if isinstance(vector, SignedRequest) else vector
    headers = {name: str(columns[col]) for name, col in _BASE_HEADERS.items() if col in columns}
    if signature_agent:
        headers["signature-agent"] = signature_agent
    if columns.get("entitlement"):
        headers["X-Entitlement-Token"] = str(columns["entitlement"])
    for name in columns.get("omit_headers") or []:
        headers.pop(str(name).lower(), None)
    for name, value in (columns.get("extra_headers") or {}).items():
        headers[str(name)] = str(value)
    return headers


def vector_keyid(vector: Mapping[str, Any]) -> str:
    """The keyid a signed-request vector's resolver lists: its ``resolver_keyid``, or else
    its ``keyid``."""
    return str(vector.get("resolver_keyid") or vector["keyid"])


def vector_resolver(vector: Mapping[str, Any]) -> RecordingResolver:
    """A ``RecordingResolver`` that finds the vector's ``resolver_pubkey_b64url`` under
    ``vector_keyid`` in any directory, and finds nothing when the vector carries no key."""
    if not vector.get("resolver_pubkey_b64url"):
        return RecordingResolver({})
    pub = b64url_decode(str(vector["resolver_pubkey_b64url"]))
    return RecordingResolver({(None, vector_keyid(vector)): pub})


def hop_resolver(vector: Mapping[str, Any]) -> RecordingResolver:
    """A ``RecordingResolver`` that answers only for the directory each hop of a multisig
    row has its key published in."""
    hops: Any = vector["hops"]
    return RecordingResolver(
        {
            (str(h["directory"]), str(h["keyid"])): b64url_decode(str(h["pubkey_b64url"]))
            for h in hops
        }
    )


def assert_recorded_reason(detail: ErrorDetail | None, row: Mapping[str, Any]) -> None:
    """Exactly the row's ``reason_field`` member of ``detail`` is populated, and its
    reason is the row's ``reason_enum``; with an empty ``reason_field``, no member is
    populated and ``detail`` has no reason."""
    populated = [f for f in REASON_FIELDS if getattr(detail, f, None) is not None]
    got = reason(detail) if detail is not None else None
    if not row["reason_field"]:
        assert populated == []
        assert got is None, f"a reason ({got}) the row does not record"
        return
    assert populated == [row["reason_field"]]
    assert got is not None
    assert got.value == row["reason_enum"]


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


def face_outcome(
    face: str, origin: Origin, now: Callable[[], datetime], key: KeyPair
) -> tuple[str, BaseException | None]:
    """The corpus outcome of resolving ``key``, which ``origin``'s directory lists, through
    the resolver ``face`` a directory-reading row names, ``wba_key_resolver`` or
    ``offer_key_resolver``, with the failure it raised, if any, for the assertion message.

    Each resolver reads through the client the SDK builds, trusting the run's test CA:
    ``CachedOfferKeyResolver`` takes it as ``verify=``, and ``WBAKeyResolver``, which takes
    no ``verify``, through ``http=guarded_client(verify=...)``, the SDK's own guarded
    client. A key handed out must be ``key``. Any failure is a refusal, read by the token
    it carries; one with no token renders as ``refused:``, which matches no row. A face the
    corpus does not name fails the test."""
    got: bytes | None = None
    failure: BaseException | None = None
    try:
        if face == "wba_key_resolver":
            options = WBAKeyResolverOptions(http=guarded_client(verify=origin.trust), now=now)
            got = WBAKeyResolver(options).resolve(key.thumbprint, origin.url)
        elif face == "offer_key_resolver":
            got = CachedOfferKeyResolver(verify=origin.trust, now=now).resolve(origin.host)
        else:
            pytest.fail(f"face {face!r} is neither resolver")
    except Exception as raised:  # the refusal is classified, not handled
        failure = raised
    if failure is not None:
        return outcome_of(False, refusal_reason(failure)), failure
    if got != key.public:
        pytest.fail(f"{face}: the resolver handed out {got!r}, not the listed key")
    return ACCEPTED, None
