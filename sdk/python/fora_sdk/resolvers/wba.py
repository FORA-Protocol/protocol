"""The WBA identity-directory key resolver + revocation poller.

Ports sdk/go/helpers/wbakeyresolver.go 1:1: resolve a thumbprint (the RFC 9421
keyid, NEVER a kid) against a WBA directory, enforcing the key's [not_before,
not_after) window and the host's revocation snapshot. The directory host that Go
threads through ctx (Signature-Agent) is passed EXPLICITLY as the second
``resolve`` argument. The gen Pydantic schemas decode the WBA docs
(thumbprint-keyed, need no kid); thumbprint reuses the byte-parity-pinned
primitive.

The monotonic revocation guard + far-future as_of clamp + revocation priming live in the
shared :class:`~fora_sdk.resolvers._revocation.RevocationBook` that
:class:`~fora_sdk.resolvers.CachedOfferKeyResolver` uses too, refreshed by BOTH the sync
directory-fetch path AND the Run poller — never poller-only.
"""

from __future__ import annotations

import queue
import random
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from fora_sdk.refusal import RefusalError
from fora_sdk.resolvers._active_key import (
    _key_active_at,
    active_ed25519_key,
    active_ed25519_key_screened,
    active_ed25519_key_with_expiry,
    active_ed25519_key_with_expiry_screened,
)
from fora_sdk.resolvers._directory_keys import (
    jwk_ed25519_public_key as _public_key_of_safe,
)
from fora_sdk.resolvers._http import guarded_client
from fora_sdk.resolvers._revocation import RevocationBook
from fora_sdk.resolvers._urls import directory_base
from fora_sdk.resolvers._wba_options import (
    DEFAULT_POLL_INTERVAL,
    DEFAULT_SYNC_DEBOUNCE,
    DEFAULT_TTL,
    AfterFn,
    NowFn,
    WBAKeyResolverOptions,
)
from fora_sdk.resolvers.documents import WBA_DIRECTORY_PATH, fetch_wba_directory
from fora_sdk.resolvers.errors import (
    DirectoryUnavailableError,
    KeyExpiredError,
    KeyRevokedError,
    UnknownKeyError,
)
from fora_sdk.thumbprint import thumbprint

if TYPE_CHECKING:
    from wire.models import JsonWebKey, WBAFile

# The resolver, its timer type, and the active-key selectors, which are defined in
# fora_sdk.resolvers._active_key and published here beside the resolver.
__all__ = [
    "AfterFn",
    "NowFn",
    "WBAKeyResolver",
    "WBAKeyResolverOptions",
    "active_ed25519_key",
    "active_ed25519_key_screened",
    "active_ed25519_key_with_expiry",
    "active_ed25519_key_with_expiry_screened",
]


@dataclass
class _DirEntry:
    file: WBAFile
    base: str
    exp: datetime


@dataclass
class _Inflight:
    """A single in-flight directory fetch for one host. Concurrent callers share
    it (singleflight): the leader fetches and publishes ``file`` xor ``error``,
    then sets ``event``; followers wait on ``event`` and read the shared result."""

    event: threading.Event
    file: WBAFile | None = None
    error: Exception | None = None


class WBAKeyResolver:
    """Resolve signing keys from WBA identity directories, matching by RFC 7638
    thumbprint.

    The directory is the origin the signature's own covered Signature-Agent member
    names. It is fetched with no redirect and must be served as
    ``application/http-message-signatures-directory+json``. Its response signature,
    present or not, is not read: every key it lists is handed out that passes the
    per-key checks the authentication page's Key Directory section states."""

    def __init__(self, options: WBAKeyResolverOptions | None = None) -> None:
        options = options or WBAKeyResolverOptions()
        self._ttl = options.ttl if options.ttl > timedelta(0) else DEFAULT_TTL
        self._poll_interval = (
            options.poll_interval if options.poll_interval > timedelta(0) else DEFAULT_POLL_INTERVAL
        )
        self._sync_debounce = (
            options.sync_debounce if options.sync_debounce > timedelta(0) else DEFAULT_SYNC_DEBOUNCE
        )
        self._now = options.now
        self._after = options.after
        self._http = options.http if options.http is not None else guarded_client()
        self._dir_lock = threading.Lock()
        self._dir_cache: dict[str, _DirEntry] = {}
        self._book = RevocationBook(self._http, self._now)
        # _last_sync throttles the unknown-thumbprint force-refresh to one per
        # window per host (anti-amplification); _inflight coalesces a concurrent
        # burst of directory fetches for one host to a single GET (singleflight).
        self._sync_lock = threading.Lock()
        self._last_sync: dict[str, datetime] = {}
        self._inflight_lock = threading.Lock()
        self._inflight: dict[str, _Inflight] = {}

    def resolve(self, keyid: str | None, directory: str) -> bytes:
        """Resolve ``keyid`` (a thumbprint) against ``directory``.

        Returns the raw Ed25519 public key. Raises UnknownKeyError for an
        unknown/absent/malformed reference (fall-through), and the distinct
        KeyRevokedError / KeyExpiredError / DirectoryUnavailableError for the
        fail-closed verdicts. It also raises RevocationUnevaluatedError (token
        ``revocation_unevaluated``) when the directory declares a revocation_url on its
        own host but no snapshot has landed (revocation could not be evaluated) —
        DISTINCT from KeyRevokedError ("evaluated and revoked"). A revocation_url on
        another host names no channel and never causes it.
        """
        if directory == "" or not keyid:
            raise UnknownKeyError(f"no signature-agent directory for keyid={keyid!r}")
        try:
            base, host = directory_base(directory)
        except (ValueError, RefusalError) as exc:
            # A Signature-Agent that does not name a fetchable directory cannot resolve a
            # key: this is "not a directory", not "the directory is down", so it stays a
            # fall-through. The refusal that says why, the scheme's included, is its cause.
            raise UnknownKeyError(f"cannot resolve signature-agent {directory!r}: {exc}") from exc
        file = self._wba_file(base, host)
        key = _key_by_thumbprint(file, keyid)
        if key is None:
            # The self-heal force-refresh bypasses the TTL cache — the lever an
            # unauthenticated caller pulls once per unknown thumbprint. Gate it to
            # one fetch per debounce window per host: inside the window a lookup starts
            # no fetch. It waits for a read of the host's directory that is running, and
            # is judged by what that read returns, never by the copy it holds; with no
            # read running, the thumbprint is reported unknown (rotation self-heal still
            # works — the first unknown lookup in each window refetches).
            refetched = self._refetch(base, host)
            if refetched is None:
                raise UnknownKeyError(f"keyid={keyid!r} host={host!r} (refresh debounced)")
            file = refetched
            key = _key_by_thumbprint(file, keyid)
            if key is None:
                # Removal is fall-through (unknown), never revocation.
                raise UnknownKeyError(f"keyid={keyid!r} host={host!r}")
        if self._book.is_revoked(host, keyid):
            raise KeyRevokedError(f"keyid={keyid!r}")
        # Fail closed on unevaluated revocation: the directory advertises a revocation
        # channel on its own host but we hold no snapshot for it, so we cannot assert the
        # key is un-revoked.
        self._book.admit(base, host, file)
        if not _key_active_at(key, self._now()):
            raise KeyExpiredError(f"keyid={keyid!r}")
        return _public_key_of(key)

    def run(self, stop: threading.Event) -> None:
        """Drive the revocation poller until ``stop`` is set. Each tick refreshes
        every known host's revocation snapshot on a jittered interval."""
        while not stop.is_set():
            timer = self._after(self._jittered_interval())
            if not _wait_timer(timer, stop):
                return
            self._refresh_all_revocations()

    def _wba_file(self, base: str, host: str) -> WBAFile:
        with self._dir_lock:
            entry = self._dir_cache.get(host)
            if entry is not None and self._now() < entry.exp:
                return entry.file
        return self._sync_refresh(base, host)

    def _refetch(self, base: str, host: str) -> WBAFile | None:
        """Read ``host``'s directory again for a thumbprint the copy at hand does not
        list: wait for a read of ``host`` that is running; with none running, start one
        outside the debounce window, and start none inside it. ``None`` when neither
        applies. The check for a running read, the debounce decision and the start are
        one step under the in-flight lock, so a lookup cannot arrive between the decision
        and the start and miss the read."""
        with self._inflight_lock:
            pending = self._inflight.get(host)
            leader = pending is None and self._begin_sync(host)
            if leader:
                pending = _Inflight(event=threading.Event())
                self._inflight[host] = pending
        if pending is None:
            return None
        return self._lead_refresh(base, host, pending) if leader else _await_inflight(pending)

    def _begin_sync(self, host: str) -> bool:
        """Whether an unknown-thumbprint force-refresh for ``host`` may proceed
        now, recording the attempt when it does — at most one per debounce window
        per host, so N unknown thumbprints for one host drive ONE fetch, not N."""
        now = self._now()
        with self._sync_lock:
            last = self._last_sync.get(host)
            if last is not None and now - last < self._sync_debounce:
                return False
            self._last_sync[host] = now
            return True

    def _sync_refresh(self, base: str, host: str) -> WBAFile:
        """Force-fetch ``host``'s directory, bypassing the TTL cache. A concurrent
        burst for the same host coalesces to ONE in-flight GET: the first caller
        leads the fetch, peers wait on its shared result (singleflight)."""
        with self._inflight_lock:
            pending = self._inflight.get(host)
            if pending is not None:
                leader = False
            else:
                pending = _Inflight(event=threading.Event())
                self._inflight[host] = pending
                leader = True
        if not leader:
            return _await_inflight(pending)
        return self._lead_refresh(base, host, pending)

    def _lead_refresh(self, base: str, host: str, pending: _Inflight) -> WBAFile:
        """Fetch the directory and its revocation list, and cache the directory only once
        its list has been read, so a caller that arrives during the list read waits for
        this fetch. A directory whose list was never read is a discovery failure: it raises
        ``RevocationUnevaluatedError`` and is kept nowhere, so the next request reads it
        again."""
        try:
            file = self._fetch_directory(base)
            self._book.refresh(base, host, file)
            self._book.admit(base, host, file)
            with self._dir_lock:
                self._dir_cache[host] = _DirEntry(file=file, base=base, exp=self._now() + self._ttl)
            pending.file = file
            return file
        except Exception as exc:  # published to waiters, then re-raised
            pending.error = exc
            raise
        finally:
            with self._inflight_lock:
                self._inflight.pop(host, None)
            pending.event.set()

    def _fetch_directory(self, base: str) -> WBAFile:
        # No redirect and the profile's media type; every key the directory lists.
        return fetch_wba_directory(self._http, base + WBA_DIRECTORY_PATH)

    def revoked(self, key_id: str, directory: str) -> bool:
        """Whether ``key_id`` (a thumbprint) is on the revocation list of the key
        directory ``directory`` names, and on no other list.

        A list covers only its own directory's keys: no party's list revokes another
        party's key, even when it names that key's thumbprint. ``directory`` is a
        directory reference as ``resolve`` reads it off a Signature-Agent member (an
        https origin or a bare host), normalized the same way; its host names the
        same directory as a fetched one under the request-recipient identity rule
        (case folded, a port of 443 written out the same as none). An empty or
        unusable reference, or an empty ``key_id``, answers False.

        The answer is membership, INDEPENDENT of WBA directory membership:
        ``resolve`` gates a key only when the directory lists it (removal is not
        revocation), so a key resolved from another source — e.g. a static
        bootstrap file holding a copy of that party's key — is invisible to that
        path, and ``revoked`` is the fail-closed hook a composite consults against
        the key owner's own list. A directory's list is known once the directory
        has been fetched, including a directory that lists no key; before that it
        answers False (membership only, never an outage).
        """
        if key_id == "" or directory == "":
            return False
        try:
            _, host = directory_base(directory)
        except (ValueError, RefusalError):
            return False
        return self._book.listed(host, key_id)

    def _refresh_all_revocations(self) -> None:
        with self._dir_lock:
            entries = {host: (entry.base, entry.file) for host, entry in self._dir_cache.items()}
        for host, (base, file) in entries.items():
            self._book.refresh(base, host, file)

    def _jittered_interval(self) -> timedelta:
        base = self._poll_interval
        delta = base / 10
        if delta <= timedelta(0):
            return base
        seconds = delta.total_seconds()
        return base + timedelta(seconds=random.uniform(-seconds, seconds))


def _await_inflight(pending: _Inflight) -> WBAFile:
    """Block on the leader's in-flight fetch and return its shared result, or
    re-raise the leader's error. The leader publishes ``file`` xor ``error``
    before setting ``event``."""
    pending.event.wait()
    if pending.error is not None:
        raise pending.error
    if pending.file is None:  # unreachable: leader sets file xor error
        raise DirectoryUnavailableError("wba directory in-flight coalescing lost result")
    return pending.file


def _wait_timer(timer: queue.Queue[datetime], stop: threading.Event) -> bool:
    """Block on ``timer`` while remaining responsive to ``stop``. Returns True
    when the timer fired, False when ``stop`` was set first."""
    while not stop.is_set():
        try:
            timer.get(timeout=0.05)
        except queue.Empty:
            continue
        return True
    return False


def _key_by_thumbprint(file: WBAFile, keyid: str) -> JsonWebKey | None:
    for key in file.keys or []:
        pub = _public_key_of_safe(key)
        if pub is None:
            continue
        if thumbprint(pub) == keyid:
            return key
    return None


def _public_key_of(key: JsonWebKey) -> bytes:
    raw = _public_key_of_safe(key)
    if raw is None:
        raise DirectoryUnavailableError("wba jwk decode")
    return raw
