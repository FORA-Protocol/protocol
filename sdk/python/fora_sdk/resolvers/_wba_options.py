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

    A duration that is not positive takes its default. A directory that declares a
    revocation list on its own host fails closed until the list has been read: nothing
    turns that off.

    ``http`` defaults to an SSRF-guarded client: the directory host is derived from the
    caller-supplied Signature-Agent and fetched before the Ed25519 check, so an unguarded
    default would be a pre-auth SSRF lever. A client supplied here is used as given:
    its address check and TLS trust are the caller's, and every check of the documents
    runs all the same, the directory read over https with no redirect and the revocation
    list over https on every hop. For TLS roots other than certifi's, pass
    ``http=guarded_client(verify=context)``: the SDK's own guarded client, with those
    roots.
    """

    ttl: timedelta = DEFAULT_TTL
    poll_interval: timedelta = DEFAULT_POLL_INTERVAL
    sync_debounce: timedelta = DEFAULT_SYNC_DEBOUNCE
    now: NowFn = now_utc
    after: AfterFn = default_after
    http: httpx.Client | None = None
