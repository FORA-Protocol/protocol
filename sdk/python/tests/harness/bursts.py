"""A burst of concurrent callers released together, for the single-flight tests."""

from __future__ import annotations

import threading
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.peers import Gate


#: How long a test lets a caller run while the read it must wait for is held. A caller
#: that waits cannot return within it; one that starts late finds what the read cached,
#: so a slow start never fails a test.
JOIN_WINDOW = 0.2


class Burst:
    """``size`` threads that each call ``call`` once, all released at the same moment.

    After ``join``, ``results[i]`` holds what caller ``i`` returned and ``errors[i]`` the
    exception it raised; the one it did not use stays ``None``."""

    def __init__(self, size: int, call: Callable[[], bytes | None]) -> None:
        self.size = size
        self.results: list[bytes | None] = [None] * size
        self.errors: list[Exception | None] = [None] * size
        self._call = call
        self._barrier = threading.Barrier(size)
        self._threads = [threading.Thread(target=self._run, args=(i,)) for i in range(size)]

    def _run(self, i: int) -> None:
        self._barrier.wait()
        try:
            self.results[i] = self._call()
        except Exception as exc:  # recorded per caller, asserted after join
            self.errors[i] = exc

    def start(self) -> None:
        """Start every caller."""
        for t in self._threads:
            t.start()

    def waiting(self, seconds: float) -> bool:
        """Whether every caller is still running ``seconds`` from now: a caller that waits
        for a read the test holds has not returned by then."""
        deadline = time.monotonic() + seconds
        for t in self._threads:
            t.join(timeout=max(0.0, deadline - time.monotonic()))
        return all(t.is_alive() for t in self._threads)

    def join(self) -> None:
        """Wait up to five seconds for each caller to finish."""
        for t in self._threads:
            t.join(timeout=5)


def call_twice(gate: Gate, call: Callable[[], bytes | None]) -> list[bytes | None]:
    """Run ``call``, and once ``gate`` holds the read it makes, run it again; require the
    second call to wait for that read, open the gate, and return both results, the first
    call's first: how a test shows that a call arriving during a held read shares it. A
    call that raised fails the test."""
    first = Burst(1, call)
    second = Burst(1, call)
    try:
        first.start()
        gate.arrived.get(timeout=5)
        second.start()
        assert second.waiting(JOIN_WINDOW), f"the second call returned: {second.errors}"
    finally:
        gate.opened.set()
    first.join()
    second.join()
    assert (first.errors, second.errors) == ([None], [None])
    return first.results + second.results
