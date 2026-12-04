"""The test clock: ``clock``."""

from __future__ import annotations

import queue
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

#: Where a clock starts: well inside the validity windows the document builders emit.
ANCHOR = datetime(2026, 5, 1, 12, 0, 0, tzinfo=UTC)
HOUR = timedelta(hours=1)


class PollSignals:
    """Bridges a poller's ``on_poll_armed`` and ``on_poll_cycle`` seams to a test: it waits
    for the poller to arm its timer, moves the clock, then waits for the refresh to
    complete."""

    def __init__(self) -> None:
        self.armed: queue.Queue[bool] = queue.Queue()
        self.cycled: queue.Queue[bool] = queue.Queue()

    def on_armed(self) -> None:
        self.armed.put(True)

    def on_cycled(self) -> None:
        self.cycled.put(True)

    def cross_one(self, clock: Clock, advance: timedelta) -> None:
        """Wait for one armed timer, advance ``clock`` by ``advance``, wait for the cycle."""
        self.armed.get(timeout=5)
        clock.advance(advance)
        self.cycled.get(timeout=5)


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
