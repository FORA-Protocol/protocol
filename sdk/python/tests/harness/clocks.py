"""The test clock: ``clock``."""

from __future__ import annotations

import queue
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

#: Where a clock starts: well inside the validity windows the document builders emit.
ANCHOR = datetime(2026, 5, 1, 12, 0, 0, tzinfo=UTC)
HOUR = timedelta(hours=1)
#: The fixed window a test signs a request in, in unix seconds: the ``created`` and the
#: ``expires`` of a signature whose bytes a test compares.
SIGNED_AT = 1_700_000_000
SIGNED_UNTIL = SIGNED_AT + 300


class PollSignals:
    """Observes a poller through its timer source, the only seam it has: a call of its
    ``after`` is the poller arming its timer, and the call after that is the poller having
    finished the refresh the timer woke it for. ``after`` is passed to the resolver in place
    of ``clock.after``, and :meth:`cross_one` waits for one armed timer, moves the clock past
    it, and waits for the next."""

    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._armed: queue.Queue[bool] = queue.Queue()
        self._seen = False

    def after(self, delay: timedelta) -> queue.Queue[datetime]:
        """The poller's timer source: ``clock.after``, noting that the poller armed it."""
        timer = self._clock.after(delay)
        self._armed.put(True)
        return timer

    def cross_one(self, advance: timedelta) -> None:
        """Wait for the poller to arm a timer, advance the clock by ``advance``, and wait for
        the poller to arm the next, which it does once the refresh the first woke it for is
        done."""
        if not self._seen:
            self._armed.get(timeout=5)
        self._clock.advance(advance)
        self._armed.get(timeout=5)
        self._seen = True


@dataclass
class Clock:
    """A test clock, at ``ANCHOR`` unless ``at`` is given. A test passes the method whose
    type an SDK clock parameter takes: ``clock.now`` or ``clock.unix``.

    ``after(delay)`` is the timer seam of a poller: it returns a queue that receives the
    instant when ``advance`` moves the clock to or past the scheduled one, so a poller
    crosses a boundary without sleeping."""

    at: datetime = ANCHOR
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _pending: list[tuple[datetime, queue.Queue[datetime]]] = field(default_factory=list)

    def now(self) -> datetime:
        """The clock's instant."""
        with self._lock:
            return self.at

    def unix(self) -> int:
        """The clock's instant, in unix seconds."""
        return int(self.now().timestamp())

    def wall(self) -> datetime:
        """The real clock, for the test of an SDK default that reads it: the only read of
        the wall clock in a test run."""
        return datetime.now(UTC)

    def set(self, at: datetime) -> None:
        """Move the clock to ``at``, back or forward, firing the timers it passes."""
        self.advance(at - self.now())

    def after(self, delay: timedelta) -> queue.Queue[datetime]:
        """A queue that receives the instant ``delay`` after now, once the clock reaches it."""
        timer: queue.Queue[datetime] = queue.Queue(maxsize=1)
        with self._lock:
            if delay <= timedelta(0):
                timer.put(self.at)
                return timer
            self._pending.append((self.at + delay, timer))
        return timer

    def advance(self, delay: timedelta) -> None:
        """Move the clock forward by ``delay`` (back, when negative)."""
        with self._lock:
            self.at = self.at + delay
            due = [p for p in self._pending if p[0] <= self.at]
            self._pending = [p for p in self._pending if p[0] > self.at]
            fire_at = self.at
        for _, timer in due:
            timer.put(fire_at)
