"""The revocation snapshots of the key directories a resolver has read, and the one place a
``revocation_url`` is polled.

:class:`~fora_sdk.resolvers.WBAKeyResolver` and
:class:`~fora_sdk.resolvers.CachedOfferKeyResolver` each own one book, so both anchor, clamp
and guard a list by one rule, and a directory's list never answers for another directory's
keys. Port of the Go oracle's ``revocationBook``.

A directory that sets a ``revocation_url`` on its own host (the same host or a subdomain, on
the same scheme and port) names a revocation channel, and a consumer that cannot read the
list has not evaluated revocation: :meth:`RevocationBook.admit` refuses with
:class:`~fora_sdk.resolvers.RevocationUnevaluatedError`. A ``revocation_url`` anywhere else
names no channel, because a list named anywhere else revokes nothing: it is neither polled
nor waited for.
"""

from __future__ import annotations

import threading
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from fora_sdk.hosts import check_audience, host_anchored
from fora_sdk.resolvers.documents import fetch_revocation_list
from fora_sdk.resolvers.errors import DirectoryUnavailableError, RevocationUnevaluatedError

if TYPE_CHECKING:
    from collections.abc import Callable

    import httpx
    from wire.models import KeyRevocationList, WBAFile

# Bounds how far into the future a revocation snapshot's as_of may sit before it is
# clamped, so a compromised origin cannot stamp a far-future baseline that permanently
# freezes later (legitimately earlier) snapshots under the monotonic guard.
_AS_OF_SKEW = timedelta(seconds=300)


@dataclass
class _RevSet:
    thumbprints: set[str]
    # The list's as_of, clamped; None when the list carries none.
    as_of: datetime | None


def same_directory_host(a: str, b: str) -> bool:
    """Whether two directory hosts name one party under the request-recipient identity
    rule ``requester.domain`` is compared by: case folded, a port of 443 written out the
    same as none, a subdomain a different party. Hosts that rule cannot read (an IP
    literal, an internationalized name) match only when spelled identically, which the
    caller checks first. Port of the Go ``sameDirectoryHost``."""
    try:
        return check_audience(a, b) == "accepted"
    except ValueError:
        return False


def host_is_anchored(anchor: str, candidate: str) -> bool:
    """Whether ``candidate`` is anchored to ``anchor``: the same host and port, or a
    subdomain of that host on that port. An SSRF guard: a cross-host ``revocation_url``
    is skipped.

    The predicate itself is the shared :func:`~fora_sdk.hosts.host_anchored`, which is the
    ONE place the rule is written; this wrapper exists for the two things that are local to
    WBA. It answers a bool rather than raising, because a directory that names an
    unparseable ``revocation_url`` is simply not anchored. And it requires an ABSOLUTE
    reference: the shared predicate reads a schemeless value as https, which is right for an
    exchange domain and wrong here, where the value is a URL a directory published rather
    than a domain it named.
    """
    if "://" not in candidate:
        return False
    try:
        return host_anchored(anchor, candidate)
    except ValueError:
        return False


def revocation_anchored(base: str, anchor_host: str, candidate: str) -> bool:
    """Whether a directory's advertised ``revocation_url`` may be polled: the same host (or
    a subdomain) AND the same scheme the directory itself was fetched over.

    The scheme half is not redundant with the host half. The value is chosen by the
    directory being polled, so a directory served over https may name a plaintext
    ``revocation_url`` on its OWN host, which satisfies any host-only anchoring; an on-path
    answer carrying an empty list with a newer ``as_of`` would then wipe every revocation.
    This is the profile 1.0 anchoring rule. The Go SDK has moved to the profile 1.1 rule,
    under which a list off the directory's origin is a discovery failure of the directory.
    """
    if not host_is_anchored(anchor_host, candidate):
        return False
    return (
        urllib.parse.urlsplit(base).scheme.lower()
        == urllib.parse.urlsplit(candidate).scheme.lower()
    )


class RevocationBook:
    """The revocation snapshot of each key directory a resolver has read, by host.

    ``limit`` bounds the number of directories held; 0 holds every one. A directory dropped
    to make room is read again before one of its keys is used, so nothing is admitted
    unscreened.
    """

    def __init__(self, http: httpx.Client, now: Callable[[], datetime], limit: int = 0) -> None:
        self._http = http
        self._now = now
        self._limit = limit
        self._lock = threading.Lock()
        self._sets: dict[str, _RevSet] = {}

    def is_revoked(self, host: str, thumbprint: str) -> bool:
        """Whether ``thumbprint`` is on the list of the directory at ``host``."""
        with self._lock:
            held = self._sets.get(host)
            return held is not None and thumbprint in held.thumbprints

    def listed(self, host: str, key_id: str) -> bool:
        """Whether ``key_id`` is on the list of the directory ``host`` names, under the
        recipient-identity rule (:func:`same_directory_host`), and on no other list."""
        with self._lock:
            return any(
                key_id in held.thumbprints
                for fetched, held in self._sets.items()
                if fetched == host or same_directory_host(fetched, host)
            )

    def admit(self, base: str, host: str, file: WBAFile) -> None:
        """Refuse a key of directory ``file``, read from ``base`` for ``host``, when it
        declares a revocation channel whose list was never fetched: revocation was never
        evaluated, which is distinct from an empty list, which says nothing is revoked."""
        rev_url = file.revocation_url
        if not rev_url or not revocation_anchored(base, host, rev_url):
            return
        with self._lock:
            evaluated = host in self._sets
        if not evaluated:
            raise RevocationUnevaluatedError(f"host={host!r}")

    def refresh(self, base: str, host: str, file: WBAFile) -> None:
        """Replace ``host``'s snapshot from ``file``'s ``revocation_url``.

        Best-effort: a fetch failure leaves the prior snapshot in place, never
        propagated (a stale-but-present snapshot is safer than dropping revocations on a
        transient blip); a list that was never read leaves none, and :meth:`admit`
        refuses. A ``revocation_url`` that is not anchored to the directory is not
        polled: a directory that named one on a different host would otherwise steer the
        poller at an arbitrary target every cadence, and one named over plaintext on its
        own host would be polled in the clear.
        """
        rev_url = file.revocation_url
        if not rev_url or not revocation_anchored(base, host, rev_url):
            return
        try:
            snapshot = fetch_revocation_list(self._http, rev_url)
        except DirectoryUnavailableError:
            return
        self._store(host, snapshot)

    def _store(self, host: str, snapshot: KeyRevocationList) -> None:
        """Keep ``snapshot`` as ``host``'s list unless it is a rollback.

        Monotonic guard: when both the list held and the list just read carry ``as_of``,
        the new one replaces the held one only when its ``as_of`` is strictly later; one
        that is not is a rollback and is ignored, so a revoked thumbprint is never silently
        un-revoked. ``as_of`` is optional in ``KeyRevocationList``, and a list without one
        is never older than the list held, so it replaces it, as does any list that follows
        a list without one. A host's first list is always stored. Port of the Go oracle's
        ``revocationBook.store``.
        """
        as_of = snapshot.as_of
        if as_of is not None:
            as_of = min(as_of, self._now() + _AS_OF_SKEW)  # clamp a far-future baseline
        with self._lock:
            prev = self._sets.get(host)
            if (
                prev is not None
                and as_of is not None
                and prev.as_of is not None
                and as_of <= prev.as_of
            ):
                return
            self._make_room(host)
            self._sets[host] = _RevSet(set(snapshot.revoked or []), as_of)

    def _make_room(self, host: str) -> None:
        """Drop one other directory when ``host`` would exceed the limit. The caller holds
        the lock."""
        if host in self._sets or self._limit == 0 or len(self._sets) < self._limit:
            return
        del self._sets[next(iter(self._sets))]
