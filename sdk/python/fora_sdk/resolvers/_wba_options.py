"""The options of the WBA key resolver, with the clock and timer it defaults to."""

from __future__ import annotations

import queue
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import httpx

DEFAULT_TTL = timedelta(hours=1)
DEFAULT_POLL_INTERVAL = timedelta(seconds=300)
# Throttle for the unknown-thumbprint force-refresh, per directory host. The
# resolver runs BEFORE the ed25519 check and the fetch host is the caller-supplied
# Signature-Agent, so this caps the outbound directory GETs an unauthenticated
# caller can drive by presenting unknown thumbprints (reflection/amplification +
# self-DoS). The SSRF guard blocks private TARGETS, not the fetch RATE.
DEFAULT_SYNC_DEBOUNCE = timedelta(seconds=5)

NowFn = Callable[[], datetime]
AfterFn = Callable[[timedelta], "queue.Queue[datetime]"]
Hook = Callable[[], None]


def now_utc() -> datetime:
    return datetime.now(UTC)


def default_after(delay: timedelta) -> queue.Queue[datetime]:
    q: queue.Queue[datetime] = queue.Queue(maxsize=1)
    timer = threading.Timer(delay.total_seconds(), lambda: q.put(now_utc()))
    timer.daemon = True
    timer.start()
    return q


@dataclass(frozen=True)
class WBAKeyResolverOptions:
    """How a :class:`WBAKeyResolver` caches, polls and fetches, the Python peer of Go
    ``resolvers.WBAKeyResolverOptions``.

    A duration that is not positive takes its default. ``require_revocation`` fails
    closed when a directory declares a revocation list that has not been fetched.

    ``http`` defaults to an SSRF-guarded client: the directory host is derived from the
    caller-supplied Signature-Agent and fetched before the Ed25519 check, so an unguarded
    default would be a pre-auth SSRF lever. A client supplied here is used as given and
    is the caller's responsibility. For TLS roots other than certifi's, pass
    ``http=guarded_client(verify=context)``: the SDK's own guarded client, with those
    roots.
    """

    ttl: timedelta = DEFAULT_TTL
    poll_interval: timedelta = DEFAULT_POLL_INTERVAL
    sync_debounce: timedelta = DEFAULT_SYNC_DEBOUNCE
    now: NowFn = now_utc
    after: AfterFn = default_after
    require_revocation: bool = False
    on_poll_armed: Hook | None = None
    on_poll_cycle: Hook | None = None
    http: httpx.Client | None = None
