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
from harness.bursts import Burst
from harness.clocks import ANCHOR, HOUR
from harness.origin import long_jwk, wba_directory

from fora_sdk import WBAKeyResolverOptions
from fora_sdk.resolvers import WBA_DIRECTORY_PATH, UnknownKeyError, WBAKeyResolver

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
    r = WBAKeyResolver(
        WBAKeyResolverOptions(
            http=own_client(origin), ttl=HOUR, sync_debounce=timedelta(seconds=5), now=clock.now
        )
    )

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
        r = WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin), ttl=HOUR, now=clock.now))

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
