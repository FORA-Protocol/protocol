"""Cached, domain-keyed offer-signing-key resolver, written once for every caller.

Home of the per-domain TTL cache → WBA-directory read → active-key-with-expiry
selection → not_after clamp that the Broker and an agent-side MCP adapter each
implemented for itself. Consolidating them here means
the clamp — the off-by-one-prone ``min(now + ttl, not_after)`` — lives and is fixed
once.

The resolver reads each exchange's key directory itself, with the checks a directory has:
https, no redirect, the directory media type, and only the keys that signed the response.
Selection is then REVOCATION-AWARE: it screens the keys against that exchange's own
revocation list, and fails closed when a list the directory names on its own host cannot
be read (:func:`active_ed25519_key_with_expiry_screened`). A window-active-but-revoked key
still listed in a CDN-cached directory is skipped, so the cache is safe to feed a
verification path. There is no way to hand it a directory or a revocation answer: an
application with static keys serves them from a :class:`~fora_sdk.core.StaticOfferKeyResolver`.

The async prefetch face mirrors the adapter's cache: because
:class:`fora_sdk.core.Verifier` resolves keys synchronously, the caller prefetches
the keys for the exchanges present in a response, then seeds a
:class:`~fora_sdk.core.StaticOfferKeyResolver` for the sort. The resolver is a
:class:`~fora_sdk.core.OfferKeyResolver` itself, which a Verifier can use directly.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from fora_sdk.core import OfferKeyResolver
from fora_sdk.refusal import RefusalError
from fora_sdk.resolvers._http import guarded_client
from fora_sdk.resolvers._revocation import RevocationBook
from fora_sdk.resolvers._urls import directory_base
from fora_sdk.resolvers.documents import WBA_DIRECTORY_PATH, fetch_wba_directory
from fora_sdk.resolvers.errors import DirectoryUnavailableError
from fora_sdk.resolvers.wba import active_ed25519_key_with_expiry_screened

if TYPE_CHECKING:
    import ssl
    from collections.abc import Callable, Iterable

    import httpx

_DEFAULT_TTL_SECONDS = 300
#: The per-domain key cache, and the revocation snapshots beside it, hold at most this many
#: exchanges: the key is a domain off an offer, an open-ended, caller-influenced key space.
#: When full, the oldest entry makes room.
_MAX_CACHED_OFFER_KEYS = 256


def _default_now() -> datetime:
    return datetime.now(UTC)


def _clamp_expiry(now: float, ttl_seconds: float, not_after: float) -> float:
    """Bound a cache entry's expiry to the key's validity window.

    The entry expires at ``min(now + ttl, not_after)`` (all epoch seconds), so a key
    is never served past its ``not_after`` even within the TTL. Extracted as a pure
    helper so the tri-language clamp corpus (``offer-key-clamp-vectors.json``) replays
    the SAME arithmetic the resolver runs, not a re-inlined copy that could drift.
    """
    return min(now + ttl_seconds, not_after)


class CachedOfferKeyResolver(OfferKeyResolver):
    """domain → exchange offer-signing key: it reads the domain's WBA directory and
    revocation list itself, TTL-cached with a not_after clamp and revocation-aware
    selection.

    ``http`` defaults to the SSRF-guarded :func:`~fora_sdk.resolvers._http.guarded_client`,
    built with ``verify`` (TLS roots replacing certifi's; not applied to an ``http=``
    client): the exchange domain arrives inside an offer, so the party choosing the address
    is not the party running the process. A client passed as ``http`` is used as given;
    its address check and TLS trust are the caller's responsibility (AGENTS.md, "SDK code"),
    and every check of the documents runs all the same: the directory is read over https
    with no redirect, and the revocation list over https on every hop. ``now`` is the
    cache-freshness,
    selection and response-signature clock (default :func:`datetime.now(UTC)`).
    ``ttl_seconds`` can only shorten how long a key, and the revocation answer it was
    selected under, is reused: zero, a negative value and a value above 300 mean 300. The
    entry's expiry is clamped to ``min(now + ttl, key.not_after)``.
    """

    def __init__(
        self,
        *,
        http: httpx.Client | None = None,
        verify: ssl.SSLContext | None = None,
        now: Callable[[], datetime] | None = None,
        ttl_seconds: int = _DEFAULT_TTL_SECONDS,
    ) -> None:
        self._http = http if http is not None else guarded_client(verify=verify)
        self._now = now if now is not None else _default_now
        self._ttl = ttl_seconds if 0 < ttl_seconds <= _DEFAULT_TTL_SECONDS else _DEFAULT_TTL_SECONDS
        self._book = RevocationBook(self._http, self._now, limit=_MAX_CACHED_OFFER_KEYS)
        self._cache: dict[str, tuple[bytes, float]] = {}

    def resolve(self, exchange: str) -> bytes | None:
        """The exchange's active offer-signing key (raw 32 bytes), or None when its
        directory lists no active, non-revoked key.

        A fresh cache entry short-circuits; a miss or TTL expiry reads the domain's WBA
        directory and revocation list, selects the first window-active, non-revoked key,
        and caches it with an expiry clamped to ``min(now + ttl, not_after)``. Any read
        failure propagates, so the Verifier rejects the offer fail-closed: a directory
        that cannot be read raises :class:`~fora_sdk.resolvers.DirectoryUnavailableError`
        (``malformed_url`` or ``scheme_refused`` as its cause for a domain that is not a
        host or names http), and a revocation list the directory names on its own host that
        was never read :class:`~fora_sdk.resolvers.RevocationUnevaluatedError`.
        """
        now_dt = self._now()
        now = now_dt.timestamp()
        hit = self._cache.get(exchange)
        if hit is not None and now < hit[1]:
            return hit[0]
        selected = self._read(exchange, now_dt)
        if selected is None:
            return None
        key, not_after = selected
        # Clamp the cache entry to the key's validity window: never serve a key past its
        # not_after, even within the TTL (mirrors the Go resolver's exp = min(now+ttl,
        # not_after)). The read check above then evicts the key at not_after and a refetch
        # fails closed once the key is inactive.
        if exchange not in self._cache and len(self._cache) >= _MAX_CACHED_OFFER_KEYS:
            del self._cache[next(iter(self._cache))]
        self._cache[exchange] = (key, _clamp_expiry(now, self._ttl, not_after.timestamp()))
        return key

    def _read(self, exchange: str, now: datetime) -> tuple[bytes, datetime] | None:
        """Select ``exchange``'s offer-signing key from its directory, screened by its list."""
        try:
            base, host = directory_base(exchange)
        except (ValueError, RefusalError) as exc:
            raise DirectoryUnavailableError(f"offer directory for {exchange!r}") from exc
        directory = fetch_wba_directory(
            self._http, f"{base}{WBA_DIRECTORY_PATH}", now=int(now.timestamp())
        )
        self._book.refresh(base, host, directory)
        self._book.admit(base, host, directory)
        # The selector screens by thumbprint alone; host names whose list answers, so no
        # other party's list is consulted.
        return active_ed25519_key_with_expiry_screened(
            directory, now, lambda thumbprint: self._book.is_revoked(host, thumbprint)
        )

    async def prefetch(self, exchanges: Iterable[str]) -> dict[str, bytes]:
        """Return ``{exchange: raw 32-byte key}`` for every resolvable exchange.

        A cache hit within the (clamped) TTL short-circuits; misses are resolved
        concurrently, on worker threads because the guarded client is synchronous. An
        unresolvable exchange (its directory unreadable, its revocation unevaluated, or no
        active non-revoked key) is simply absent from the map: the Verifier then rejects its
        offers fail-closed. Call :meth:`resolve` to learn why.

        ONE exchange never costs the others their keys: the domains in this batch come off
        UNVERIFIED offers, so a single hostile or relayed offer must not be able to empty
        the whole map and have every legitimate exchange's offers rejected.
        """
        wanted = {e for e in exchanges if e}
        results = await asyncio.gather(
            *(asyncio.to_thread(self.resolve, ex) for ex in wanted), return_exceptions=True
        )
        return {ex: key for ex, key in zip(wanted, results, strict=True) if isinstance(key, bytes)}
