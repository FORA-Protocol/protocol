"""Behavior suite for :class:`CachedOfferKeyResolver` — the domain-keyed
offer-signing-key cache that consolidates the Broker's offer-key resolver and an
agent-side MCP adapter's offer-key cache: per-domain TTL cache → WBA-directory fetch
(injected seam) → revocation-aware active-key selection → not_after clamp.

The WBA fetch is injected as a fake per-domain table (no HTTP), the clock is the
``clock`` fixture, and revocation is an injected thumbprint predicate — so the
cache, clamp, and screening are exercised deterministically without a network.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from harness.clocks import ANCHOR, HOUR
from harness.faces import run_async
from harness.origin import active_jwk, expired_jwk
from wire.models import WBAFile

from fora_sdk.resolvers import CachedOfferKeyResolver

if TYPE_CHECKING:
    from harness.clocks import Clock
    from harness.keys import KeyPair, Keys


def _directory(keys: list[dict[str, Any]]) -> WBAFile:
    return WBAFile.model_validate({"keys": keys})


class _CountingFetch:
    """An injected directory fetcher over a fixed per-domain table; counts calls."""

    def __init__(self, table: dict[str, WBAFile]) -> None:
        self._table = table
        self.calls = 0

    async def __call__(self, domain: str) -> WBAFile | None:
        self.calls += 1
        return self._table.get(domain)


def _cached_directory(
    keys: Keys, clock: Clock
) -> tuple[KeyPair, _CountingFetch, CachedOfferKeyResolver]:
    """A key, a counting fetch that serves its directory for ``ex``, and a 60 s cache over it."""
    key = keys("key")
    fetch = _CountingFetch({"ex": _directory([active_jwk(key.x)])})
    return key, fetch, CachedOfferKeyResolver(fetch=fetch, now=clock.now, ttl_seconds=60)


def test_caches_within_ttl(keys: Keys, clock: Clock) -> None:
    key, fetch, cache = _cached_directory(keys, clock)

    first = run_async(cache.prefetch(["ex"]))
    assert first == {"ex": key.public}
    # A second prefetch at the same instant is a cache hit — no second fetch.
    second = run_async(cache.prefetch(["ex"]))
    assert second == {"ex": key.public}
    assert fetch.calls == 1


def test_refetches_after_ttl(keys: Keys, clock: Clock) -> None:
    _, fetch, cache = _cached_directory(keys, clock)

    run_async(cache.prefetch(["ex"]))
    # Advance past the TTL (still inside the key window): the entry is stale → refetch.
    clock.set(ANCHOR + 2 * HOUR / 60)  # +2 minutes
    run_async(cache.prefetch(["ex"]))
    assert fetch.calls == 2


def test_clamps_expiry_to_not_after(keys: Keys, clock: Clock) -> None:
    # The TTL is far longer than the key's remaining window, so the entry must expire
    # at not_after (ANCHOR+1h), NOT at now+TTL — otherwise a key would keep verifying
    # up to a full TTL past its validity window.
    key = keys("key")
    fetch = _CountingFetch({"ex": _directory([active_jwk(key.x)])})  # not_after = ANCHOR+1h
    cache = CachedOfferKeyResolver(fetch=fetch, now=clock.now, ttl_seconds=1_000_000)

    assert run_async(cache.prefetch(["ex"])) == {"ex": key.public}
    # Just before not_after: still a cache hit.
    clock.set(ANCHOR + HOUR - HOUR / 60)
    run_async(cache.prefetch(["ex"]))
    assert fetch.calls == 1
    # At not_after the clamped entry expires → refetch; the key is now outside its
    # window, so it is absent from the result (fail-closed), proving the clamp evicted
    # at not_after rather than at the far-future now+TTL.
    clock.set(ANCHOR + HOUR)
    assert run_async(cache.prefetch(["ex"])) == {}
    assert fetch.calls == 2


def test_skips_revoked_key(keys: Keys, clock: Clock) -> None:
    # The first window-active key is revoked; the cache must serve the next active,
    # non-revoked key — it is on a verification path, so it MUST screen revocation.
    revoked_key = keys("revoked")
    live_key = keys("live")
    directory = _directory([active_jwk(revoked_key.x), active_jwk(live_key.x)])
    fetch = _CountingFetch({"ex": directory})
    asked: list[str] = []

    def revoked(tp: str, exchange: str) -> bool:
        asked.append(exchange)
        return tp == revoked_key.thumbprint

    cache = CachedOfferKeyResolver(fetch=fetch, now=clock.now, revoked=revoked)
    assert run_async(cache.prefetch(["ex"])) == {"ex": live_key.public}
    # The predicate is asked about the exchange the key came from, so it can answer
    # from that exchange's own list and no other.
    assert asked
    assert set(asked) == {"ex"}


def test_absent_when_no_active_key(keys: Keys, clock: Clock) -> None:
    # An all-retired directory yields no active key: the exchange is simply absent
    # (the Verifier then rejects its offers fail-closed).
    key = keys("key")
    fetch = _CountingFetch({"ex": _directory([expired_jwk(key.x)])})
    cache = CachedOfferKeyResolver(fetch=fetch, now=clock.now)
    assert run_async(cache.prefetch(["ex"])) == {}


def test_absent_when_fetch_unresolvable(clock: Clock) -> None:
    # A fetch that returns None (unreachable/malformed/blocked) leaves the exchange
    # absent rather than crashing the batch.
    fetch = _CountingFetch({})  # "ex" not in the table → None
    cache = CachedOfferKeyResolver(fetch=fetch, now=clock.now)
    assert run_async(cache.prefetch(["ex"])) == {}
    assert fetch.calls == 1


class _RaisingFetch:
    """An injected fetcher that resolves one domain and blows up on another."""

    def __init__(self, table: dict[str, WBAFile], explodes: str) -> None:
        self._table = table
        self._explodes = explodes

    async def __call__(self, domain: str) -> WBAFile | None:
        if domain == self._explodes:
            raise RuntimeError(f"the fetch for {domain} raised")
        return self._table.get(domain)


def test_one_raising_exchange_does_not_cost_the_others_their_keys(keys: Keys, clock: Clock) -> None:
    """A raised fetch leaves that exchange absent and every other key intact.

    The domains in a batch come off UNVERIFIED offers, so a hostile Exchange or a
    Broker relaying one chooses them. Gathering without ``return_exceptions`` meant a
    single such domain raised out of ``prefetch``, the caller got no map at all, and
    every legitimate exchange in the same batch had its offers rejected for want of a
    key. Integrity held — nothing false was verified — but availability did not.

    The default fetch is contracted to return None rather than raise, and it does.
    This asserts the batch survives an injected fetch that breaks that contract
    anyway, because one seam's bug must not become every exchange's outage.
    """
    key = keys("key")
    fetch = _RaisingFetch({"good": _directory([active_jwk(key.x)])}, explodes="bad")
    cache = CachedOfferKeyResolver(fetch=fetch, now=clock.now, ttl_seconds=60)

    out = run_async(cache.prefetch(["bad", "good"]))

    assert out == {"good": key.public}, "the raising exchange must be absent, not fatal"
