"""Anti-amplification parity (Python port of the Go
wbakeyresolver_debounce_test.go).

The unknown-thumbprint force-refresh is throttled to one directory fetch per
debounce window per host, and a concurrent burst coalesces to one in-flight
fetch. Because the resolver runs BEFORE the ed25519 check and the fetch host is
the caller-supplied Signature-Agent, an unauthenticated caller must not drive N
outbound GETs with N unknown-thumbprint requests.

The SAME behavioral bound as go/ts: a fetch-COUNTING origin + an injected clock
assert a burst of N unknown lookups -> 1 fetch (independent of N); the window
resumes after sync_debounce; a concurrent burst -> 1 fetch.
"""

from __future__ import annotations

import threading
from datetime import timedelta

import pytest
from harness.loopback import loopback_client
from harness.origin import (
    ANCHOR,
    HOUR,
    MutableClock,
    Origin,
    long_jwk,
    make_key,
    wba_file_json,
)

from fora_sdk.resolvers import WBA_DIRECTORY_PATH, UnknownKeyError, WBAKeyResolver


def test_unknown_thumbprint_burst_debounced() -> None:
    """A burst of N unknown lookups for one host forces exactly ONE directory
    fetch (independent of N); a lookup after the debounce window fetches again.

    RED before the fix: the unknown path force-fetches on every miss -> N fetches.
    """
    known = make_key()
    origin = Origin(tls=True)
    origin.set_wba(wba_file_json([long_jwk(known.x)]))
    try:
        clock = MutableClock(ANCHOR)
        r = WBAKeyResolver(
            http=loopback_client(),
            ttl=HOUR,
            sync_debounce=timedelta(seconds=5),
            now=clock,
        )

        # Prime the directory cache with the known key (no force-refresh), then
        # measure only the forced fetches the burst triggers.
        assert r.resolve(known.tp, origin.url) == known.raw_pub
        primed = origin.wba_hits()

        burst = 50
        for i in range(burst):
            with pytest.raises(UnknownKeyError):
                r.resolve(f"unknown-thumbprint-{i}", origin.url)
        assert origin.wba_hits() - primed == 1

        # Advance past the debounce window (still within TTL): one more forced fetch.
        clock.t = ANCHOR + timedelta(seconds=6)
        with pytest.raises(UnknownKeyError):
            r.resolve("unknown-after-window", origin.url)
        assert origin.wba_hits() - primed == 2
    finally:
        origin.close()


def test_concurrent_refresh_singleflight() -> None:
    """A concurrent burst of cold resolves for one host coalesces to a single
    outbound GET. The origin holds the leader's fetch on a gate; followers park
    inside the in-flight table until the leader completes."""
    known = make_key()
    origin = Origin(tls=True)
    origin.set_wba(wba_file_json([long_jwk(known.x)]))
    gate = origin.hold(WBA_DIRECTORY_PATH)
    try:
        r = WBAKeyResolver(http=loopback_client(), ttl=HOUR, now=MutableClock(ANCHOR))

        burst = 12
        barrier = threading.Barrier(burst)
        results: list[bytes | None] = [None] * burst
        errors: list[Exception | None] = [None] * burst

        def worker(i: int) -> None:
            barrier.wait()  # release all workers together
            try:
                results[i] = r.resolve(known.tp, origin.url)
            except Exception as exc:  # recorded per-worker, asserted after join
                errors[i] = exc

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(burst)]
        for t in threads:
            t.start()

        # The leader is parked in the origin holding the in-flight slot; followers
        # coalesce onto it. Release only after the leader has arrived.
        gate.arrived.get(timeout=5)
        gate.opened.set()
        for t in threads:
            t.join(timeout=5)

        assert errors == [None] * burst
        assert results == [known.raw_pub] * burst
        assert origin.wba_hits() == 1
    finally:
        origin.close()
