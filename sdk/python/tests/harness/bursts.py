"""A burst of concurrent callers released together, for the single-flight tests."""

from __future__ import annotations

import threading
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable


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

    def join(self) -> None:
        """Wait up to five seconds for each caller to finish."""
        for t in self._threads:
            t.join(timeout=5)
