"""Anti-amplification parity (Python port of the Go
wbakeyresolver_debounce_test.go).

The unknown-thumbprint force-refresh is throttled to one directory fetch per
debounce window per host, and a concurrent burst coalesces to one in-flight
fetch. Because the resolver runs BEFORE the ed25519 check and the fetch host is
the caller-supplied Signature-Agent, an unauthenticated caller must not drive N
outbound GETs with N unknown-thumbprint requests.

The SAME behavioral bound as go/ts: a fetch-COUNTING origin (a peer on the peer
network) + the ``clock`` fixture assert a burst of N unknown lookups -> 1 fetch
(independent of N); the window resumes after sync_debounce; a concurrent burst -> 1
fetch.
"""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from harness.bursts import Burst, call_twice
from harness.clocks import ANCHOR, HOUR
from harness.origin import long_jwk, wba_directory, wba_resolver

from fora_sdk.resolvers import WBA_DIRECTORY_PATH, UnknownKeyError

if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import Any

    from harness.clocks import Clock
    from harness.keys import Keys
    from harness.origin import Origin


def test_unknown_thumbprint_burst_debounced(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    """A burst of N unknown lookups for one host forces exactly ONE directory
    fetch (independent of N); a lookup after the debounce window fetches again.

    RED before the fix: the unknown path force-fetches on every miss -> N fetches.
    """
    known = keys("debounce-known")
    origin.directory(wba_directory([long_jwk(known.x)]))
    r = wba_resolver(own_client(origin), clock, ttl=HOUR, sync_debounce=timedelta(seconds=5))

    # Prime the directory cache with the known key (no force-refresh), then
    # measure only the forced fetches the burst triggers.
    assert r.resolve(known.thumbprint, origin.url) == known.public
    primed = origin.hits(WBA_DIRECTORY_PATH)

    burst = 50
    for i in range(burst):
        with pytest.raises(UnknownKeyError):
            r.resolve(f"unknown-thumbprint-{i}", origin.url)
    assert origin.hits(WBA_DIRECTORY_PATH) - primed == 1

    # Advance past the debounce window (still within TTL): one more forced fetch.
    clock.set(ANCHOR + timedelta(seconds=6))
    with pytest.raises(UnknownKeyError):
        r.resolve("unknown-after-window", origin.url)
    assert origin.hits(WBA_DIRECTORY_PATH) - primed == 2


def test_concurrent_refresh_singleflight(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    """A concurrent burst of cold resolves for one host coalesces to a single
    outbound GET. The origin holds the leader's fetch on a gate; followers park
    inside the in-flight table until the leader completes."""
    known = keys("debounce-singleflight")
    origin.directory(wba_directory([long_jwk(known.x)]))
    gate = origin.hold(WBA_DIRECTORY_PATH)
    try:
        r = wba_resolver(own_client(origin), clock, ttl=HOUR)

        burst = Burst(12, lambda: r.resolve(known.thumbprint, origin.url))
        burst.start()

        # The leader is parked in the origin holding the in-flight slot; followers
        # coalesce onto it. Release only after the leader has arrived.
        gate.arrived.get(timeout=5)
        gate.opened.set()
        burst.join()

        assert burst.errors == [None] * burst.size
        assert burst.results == [known.public] * burst.size
        assert origin.hits(WBA_DIRECTORY_PATH) == 1
    finally:
        gate.opened.set()


def test_lookups_during_a_rotation_both_get_the_new_key(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    """The directory rotates to a key the cached copy does not list. The first lookup for
    it refetches the directory. A second lookup for it, inside the debounce window while
    that refetch is held, starts no fetch of its own: it waits for the refetch and gets the
    new key, where answering from the old copy would raise ``UnknownKeyError``."""
    old, new = keys("rotation-old"), keys("rotation-new")
    origin.directory(wba_directory([long_jwk(old.x)]))
    r = wba_resolver(own_client(origin), clock, ttl=HOUR)
    assert r.resolve(old.thumbprint, origin.url) == old.public
    origin.directory(wba_directory([long_jwk(new.x)]))
    gate = origin.hold(WBA_DIRECTORY_PATH)

    got = call_twice(gate, lambda: r.resolve(new.thumbprint, origin.url))

    assert got == [new.public, new.public]
    assert origin.hits(WBA_DIRECTORY_PATH) == 2
