"""Behavior suite for :class:`CachedOfferKeyResolver` — the domain-keyed
offer-signing-key cache that consolidates the Broker's offer-key resolver and an
agent-side MCP adapter's offer-key cache: per-domain TTL cache → WBA-directory read →
revocation-aware active-key selection → not_after clamp.

Each exchange is a live origin on the peer network that serves its directory and, when a
test says so, its revocation list, read through the SDK's guarded client with the run's
test CA as the trust parameter. The clock is the ``clock`` fixture, so the cache, clamp and
screening are exercised deterministically. The refusals are in
``test_resolvers_offer_directory_read.py`` and the corpus replays.
"""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clocks import ANCHOR, HOUR
from harness.faces import run_async
from harness.origin import active_jwk, expired_jwk, revocations, wba_directory, wba_jwk

from fora_sdk.resolvers import WBA_DIRECTORY_PATH, CachedOfferKeyResolver

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.clocks import Clock
    from harness.keys import KeyPair, Keys
    from harness.origin import Origin


def _cache(origin: Origin, own_client: Callable[..., Any], clock: Clock, **options: Any) -> Any:
    """A cache that reads through the SDK's guarded client, trusting the origin's CA."""
    return CachedOfferKeyResolver(http=own_client(origin), now=clock.now, **options)


def _serving(origin: Origin, keys: Keys, **options: Any) -> KeyPair:
    """``origin`` serves one window-active key, and the key is returned."""
    key = keys("key")
    origin.directory(wba_directory([active_jwk(key.x)]), **options)
    return key


def test_caches_within_ttl(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    key = _serving(origin, keys)
    cache = _cache(origin, own_client, clock, ttl_seconds=60)

    assert run_async(cache.prefetch([origin.host])) == {origin.host: key.public}
    # A second prefetch at the same instant is a cache hit — no second read.
    assert run_async(cache.prefetch([origin.host])) == {origin.host: key.public}
    assert origin.hits(WBA_DIRECTORY_PATH) == 1


def test_refetches_after_ttl(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    _serving(origin, keys)
    cache = _cache(origin, own_client, clock, ttl_seconds=60)

    run_async(cache.prefetch([origin.host]))
    # Past the TTL (still inside the key window): the entry is stale → read again.
    clock.advance(timedelta(minutes=2))
    run_async(cache.prefetch([origin.host]))
    assert origin.hits(WBA_DIRECTORY_PATH) == 2


@pytest.mark.parametrize("ttl_seconds", [1_000_000, 301, 0, -5], ids=lambda t: f"ttl={t}")
def test_a_ttl_can_only_shorten_the_five_minute_default(
    ttl_seconds: int, origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    """A value above five minutes, zero and a negative value all mean five minutes: the
    answer a key was selected under, revocation included, is never older than that."""
    _serving(origin, keys)
    cache = _cache(origin, own_client, clock, ttl_seconds=ttl_seconds)

    run_async(cache.prefetch([origin.host]))
    clock.advance(timedelta(seconds=299))
    run_async(cache.prefetch([origin.host]))
    assert origin.hits(WBA_DIRECTORY_PATH) == 1, "the entry went stale before five minutes"
    clock.advance(timedelta(seconds=2))
    run_async(cache.prefetch([origin.host]))
    assert origin.hits(WBA_DIRECTORY_PATH) == 2, "the entry outlived five minutes"


def test_clamps_expiry_to_not_after(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    # The TTL is longer than the key's remaining window, so the entry must expire at
    # not_after, NOT at now+TTL — otherwise a key would keep verifying past its window.
    key = keys("key")
    origin.directory(wba_directory([wba_jwk(key.x, ANCHOR - HOUR, ANCHOR + timedelta(seconds=60))]))
    cache = _cache(origin, own_client, clock)

    assert run_async(cache.prefetch([origin.host])) == {origin.host: key.public}
    # Just before not_after: still a cache hit.
    clock.advance(timedelta(seconds=59))
    run_async(cache.prefetch([origin.host]))
    assert origin.hits(WBA_DIRECTORY_PATH) == 1
    # At not_after the clamped entry expires → read again; the key is now outside its
    # window, so it is absent (fail-closed): the clamp evicted at not_after, not at now+TTL.
    clock.advance(timedelta(seconds=1))
    assert run_async(cache.prefetch([origin.host])) == {}
    assert origin.hits(WBA_DIRECTORY_PATH) == 2


def test_skips_a_key_its_own_exchange_revoked(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    # The first window-active key is on the exchange's own revocation list; the cache must
    # serve the next active, non-revoked key — it is on a verification path.
    revoked_key = keys("revoked")
    live_key = keys("live")
    origin.directory(
        wba_directory(
            [active_jwk(revoked_key.x), active_jwk(live_key.x)],
            revocation_url=origin.revocation_url(),
        )
    )
    origin.revocations(revocations(ANCHOR, [revoked_key.thumbprint]))
    cache = _cache(origin, own_client, clock)

    assert run_async(cache.prefetch([origin.host])) == {origin.host: live_key.public}
    assert cache.resolve(origin.host) == live_key.public


def test_another_exchanges_list_revokes_nothing(
    origin: Origin,
    origins: Callable[..., Origin],
    own_client: Callable[..., Any],
    keys: Keys,
    clock: Clock,
) -> None:
    """A thumbprint another exchange's list names does not revoke this exchange's key."""
    key = keys("key")
    other = origins()
    other.directory(wba_directory([active_jwk(key.x)], revocation_url=other.revocation_url()))
    other.revocations(revocations(ANCHOR, [key.thumbprint]))
    origin.directory(wba_directory([active_jwk(key.x)]))
    cache = _cache(origin, own_client, clock)

    assert run_async(cache.prefetch([origin.host, other.host])) == {origin.host: key.public}


def test_absent_when_no_active_key(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    # An all-retired directory yields no active key: the exchange is simply absent (the
    # Verifier then rejects its offers fail-closed).
    origin.directory(wba_directory([expired_jwk(keys("key").x)]))
    cache = _cache(origin, own_client, clock)

    assert run_async(cache.prefetch([origin.host])) == {}
    assert cache.resolve(origin.host) is None


def test_one_failing_exchange_does_not_cost_the_others_their_keys(
    origin: Origin,
    origins: Callable[..., Origin],
    own_client: Callable[..., Any],
    keys: Keys,
    clock: Clock,
) -> None:
    """An exchange whose directory cannot be read is absent and every other key is intact.

    The domains in a batch come off UNVERIFIED offers, so a hostile Exchange or a Broker
    relaying one chooses them: one that fails must not empty the map and have every
    legitimate exchange's offers rejected for want of a key.
    """
    key = _serving(origin, keys)
    broken = origins()
    broken.directory(Answer.bytes(status=500))
    cache = _cache(origin, own_client, clock)

    out = run_async(cache.prefetch([broken.host, origin.host, "http://exchange.example"]))

    assert out == {origin.host: key.public}, "the failing exchanges must be absent, not fatal"
