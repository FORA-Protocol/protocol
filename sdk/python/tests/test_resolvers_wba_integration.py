"""Integration suite (TDD red) for the ported WBA key resolver — mirroring
sdk/go/helpers/wbakeyresolver_test.go 1:1 (all 14 tests) plus a malformed
Signature-Agent case (→ unknown). The WBA directory host that Go threads through ctx
(Signature-Agent) is passed EXPLICITLY as the second ``resolve`` argument in the
port: ``resolve(thumbprint, directory)``.

Every case drives a REAL TLS origin on the peer network (the ``origin`` fixture) through the
SDK's guarded client, which trusts the peer's test CA; the ``clock`` fixture and the
poll-timer seam are injected so no test sleeps. The monotonic guard / as_of clamp /
forward-progress cases run via Resolve + TTL-expiry (NO poller), so a poller-only
guard would fail them — only the poller test exercises the background Run poller,
via the on_poll_armed/on_poll_cycle determinism seams.

RED CONTRACT: ``fora_sdk.resolvers`` does not exist yet — the file is RED at
collection on the missing faces, not on a fixture error.
"""

from __future__ import annotations

import threading
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from harness.answers import Answer
from harness.clocks import ANCHOR, HOUR, PollSignals
from harness.origin import (
    active_jwk,
    expired_jwk,
    long_jwk,
    revocations,
    wba_directory,
    wba_jwk,
)

from fora_sdk import WBAKeyResolverOptions

# RED: the WBA face and its typed sentinels do not exist yet (TDD red).
from fora_sdk.resolvers import (
    DirectoryUnavailableError,
    DocumentNotFoundError,
    KeyExpiredError,
    KeyRevokedError,
    UnknownKeyError,
    WBAKeyResolver,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import Any

    from harness.clocks import Clock
    from harness.keys import KeyPair, Keys
    from harness.origin import Origin


def test_wba_active(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    k = keys("wba-active")
    origin.directory(wba_directory([active_jwk(k.x)]))
    r = WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin), now=clock.now))
    assert r.resolve(k.thumbprint, origin.url) == k.public


def test_wba_key_expired(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    k = keys("wba-expired")
    origin.directory(wba_directory([expired_jwk(k.x)]))
    r = WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin), now=clock.now))
    with pytest.raises(KeyExpiredError):
        r.resolve(k.thumbprint, origin.url)


def test_wba_unknown_key(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    k = keys("wba-unknown")
    origin.directory(wba_directory([active_jwk(k.x)]))
    r = WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin), now=clock.now))
    with pytest.raises(UnknownKeyError):
        r.resolve("absent-thumbprint", origin.url)


def test_wba_key_revoked(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    k = keys("wba-revoked")
    origin.directory(wba_directory([active_jwk(k.x)], origin.revocation_url()))
    origin.revocations(revocations(ANCHOR, [k.thumbprint]))
    r = WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin), now=clock.now))
    with pytest.raises(KeyRevokedError):
        r.resolve(k.thumbprint, origin.url)


def test_wba_rotation_self_heal(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    k1 = keys("wba-rotation-1")
    k2 = keys("wba-rotation-2")
    origin.directory(wba_directory([active_jwk(k1.x)]))  # prime: only k1
    r = WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin), ttl=HOUR, now=clock.now))
    assert r.resolve(k1.thumbprint, origin.url) == k1.public
    origin.directory(wba_directory([active_jwk(k1.x), active_jwk(k2.x)]))  # rotate k2 in
    # Cache still holds k1-only, so the k2 lookup must trigger a self-heal
    # re-fetch even before the TTL expires.
    assert r.resolve(k2.thumbprint, origin.url) == k2.public


def _revoked_key(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock, name: str
) -> tuple[KeyPair, WBAKeyResolver]:
    """Publish a key under ``name`` and a revocation of it; return the key and a resolver
    that has been seen refusing it."""
    k = keys(name)
    origin.directory(wba_directory([long_jwk(k.x)], origin.revocation_url()))
    origin.revocations(revocations(ANCHOR, [k.thumbprint]))
    r = WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin), ttl=HOUR, now=clock.now))
    with pytest.raises(KeyRevokedError):
        r.resolve(k.thumbprint, origin.url)
    return k, r


def test_wba_revocation_rollback_ignored(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    # Monotonic guard: an older-as_of snapshot must NOT un-revoke. Runs via
    # Resolve + TTL-expiry (no poller).
    k, r = _revoked_key(origin, own_client, keys, clock, "wba-rollback")
    # Publish a rolled-back (older as_of) snapshot that drops the revocation.
    origin.revocations(revocations(ANCHOR - HOUR, []))
    clock.set(ANCHOR + 2 * HOUR)  # expire TTL → re-fetch + revocation refresh
    with pytest.raises(KeyRevokedError):
        r.resolve(k.thumbprint, origin.url)


def test_wba_revocation_forward_progress_applied(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    # Forward progress: a strictly-newer empty snapshot DOES un-revoke.
    k, r = _revoked_key(origin, own_client, keys, clock, "wba-forward")
    origin.revocations(revocations(ANCHOR + HOUR, []))
    clock.set(ANCHOR + 2 * HOUR)  # expire TTL
    assert r.resolve(k.thumbprint, origin.url) == k.public


def test_wba_first_poll_far_future_as_of_clamp(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    # A far-future first as_of is clamped to now+skew so a later honest snapshot
    # still applies (first-poll integrity).
    k = keys("wba-clamp")
    origin.directory(wba_directory([long_jwk(k.x)], origin.revocation_url()))
    origin.revocations(revocations(ANCHOR + 10000 * HOUR, []))
    r = WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin), ttl=HOUR, now=clock.now))
    assert r.resolve(k.thumbprint, origin.url) == k.public  # prime
    clock.set(ANCHOR + 2 * HOUR)
    origin.revocations(revocations(ANCHOR + 2 * HOUR, [k.thumbprint]))
    with pytest.raises(KeyRevokedError):
        r.resolve(k.thumbprint, origin.url)


def test_wba_removal_is_not_revocation(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    # A key dropped from the directory is unknown, NOT revoked.
    k1 = keys("wba-removal-1")
    k2 = keys("wba-removal-2")
    origin.directory(wba_directory([long_jwk(k1.x)]))
    r = WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin), ttl=HOUR, now=clock.now))
    assert r.resolve(k1.thumbprint, origin.url) == k1.public
    origin.directory(wba_directory([long_jwk(k2.x)]))  # drop k1
    clock.set(ANCHOR + 2 * HOUR)  # expire TTL → re-fetch k1-less directory
    # Removal is a fall-through UnknownKeyError, never a KeyRevokedError.
    with pytest.raises(UnknownKeyError):
        r.resolve(k1.thumbprint, origin.url)


def test_wba_revocation_url_host_not_anchored(
    origin: Origin,
    origins: Callable[..., Origin],
    own_client: Callable[..., Any],
    keys: Keys,
    clock: Clock,
) -> None:
    # A cross-host revocation_url is skipped; the key stays valid.
    k = keys("wba-not-anchored")
    evil = origins()  # would revoke the key if polled
    evil.revocations(revocations(ANCHOR, [k.thumbprint]))
    origin.directory(wba_directory([active_jwk(k.x)], evil.revocation_url()))  # cross-host
    r = WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin), now=clock.now))
    # Not anchored → not polled → key resolves.
    assert r.resolve(k.thumbprint, origin.url) == k.public


def test_wba_no_signature_agent(
    origin: Origin, own_client: Callable[..., Any], clock: Clock
) -> None:
    # An empty directory (no Signature-Agent) → UnknownKeyError.
    r = WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin), now=clock.now))
    with pytest.raises(UnknownKeyError):
        r.resolve("any-thumbprint", "")


def test_wba_malformed_signature_agent(
    origin: Origin, own_client: Callable[..., Any], clock: Clock
) -> None:
    # A malformed (non-empty, unparseable) directory ref → UnknownKeyError
    # (fall-through), DISTINCT from a fetch failure. Malformed cannot name a
    # directory, so it is not a fail-closed halt.
    r = WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin), now=clock.now))
    with pytest.raises(UnknownKeyError):
        r.resolve("any-thumbprint", "http://")


def test_wba_ttl_cache_hit(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    # A cache hit resolves within TTL even after the origin starts 500ing.
    k = keys("wba-cache-hit")
    origin.directory(wba_directory([wba_jwk(k.x, ANCHOR - HOUR, ANCHOR + 10 * HOUR)]))
    r = WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin), ttl=HOUR, now=clock.now))
    assert r.resolve(k.thumbprint, origin.url) == k.public
    origin.directory(Answer.bytes(status=500))  # origin now fails; cached hit must still succeed
    assert r.resolve(k.thumbprint, origin.url) == k.public


@pytest.mark.parametrize(("status", "not_found"), [(500, False), (404, True)])
def test_wba_fetch_error_directory_unavailable_distinct_from_unknown(
    origin: Origin,
    own_client: Callable[..., Any],
    clock: Clock,
    status: int,
    not_found: bool,
) -> None:
    # A fetch/500 failure raises DirectoryUnavailableError, which MUST be a
    # distinct class from UnknownKeyError so a composite fails closed rather than
    # falling through. A 404 is the same failure, and also DocumentNotFoundError, so a
    # caller can tell a directory that is not there from one that is down.
    origin.directory(Answer.bytes(status=status))
    r = WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin), now=clock.now))
    with pytest.raises(DirectoryUnavailableError) as exc:
        r.resolve("any-thumbprint", origin.url)
    assert not isinstance(exc.value, UnknownKeyError)
    assert isinstance(exc.value, DocumentNotFoundError) is not_found


def test_wba_run_poller_applies_revocation(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    # The background Run poller applies a newly-published revocation without a
    # directory re-fetch, driven by the deterministic clock + armed/cycle seams
    # (no sleeps).
    k = keys("wba-poller")
    origin.directory(wba_directory([long_jwk(k.x)], origin.revocation_url()))
    origin.revocations(revocations(ANCHOR - HOUR, []))  # nothing revoked yet

    poll_interval = timedelta(seconds=10)
    signals = PollSignals()
    stop = threading.Event()

    r = WBAKeyResolver(
        WBAKeyResolverOptions(
            http=own_client(origin),
            ttl=100 * HOUR,
            poll_interval=poll_interval,
            now=clock.now,
            after=clock.after,
            on_poll_armed=signals.on_armed,
            on_poll_cycle=signals.on_cycled,
        )
    )
    thread = threading.Thread(target=r.run, args=(stop,), daemon=True)
    thread.start()
    try:
        # Prime the directory + empty revocation snapshot.
        assert r.resolve(k.thumbprint, origin.url) == k.public

        # Publish a newer snapshot revoking the key, then cross one poll boundary.
        origin.revocations(revocations(ANCHOR, [k.thumbprint]))
        signals.cross_one(clock, 2 * poll_interval)

        with pytest.raises(KeyRevokedError):
            r.resolve(k.thumbprint, origin.url)
    finally:
        stop.set()
