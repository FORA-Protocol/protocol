"""The bounds a client is configured with, and the one rule they all follow.

A bound exists to stop a peer spending the caller's time and memory, so a value that would
remove it is not a setting: ``None``, a number that is not finite, a count of bytes that is
not an integer, and anything not above zero are refused when the configuration is built,
and every other value is a bound. The RPC read cap may only be lowered from its default.
"""

from __future__ import annotations

import math
from numbers import Real


def positive_seconds(name: str, value: object) -> float:
    """``value`` as a duration in seconds, or raise.

    ``TypeError`` for a value that is not a number (``None`` and ``bool`` included),
    ``ValueError`` for one that is not finite or not above zero.
    """
    if isinstance(value, bool) or not isinstance(value, Real):
        raise TypeError(f"{name} must be a number of seconds, not {type(value).__name__}")
    seconds = float(value)
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError(f"{name} must be a finite number of seconds above zero, got {value!r}")
    return seconds


def positive_bytes(name: str, value: object, *, at_most: int | None = None) -> int:
    """``value`` as a count of bytes, or raise.

    ``TypeError`` for a value that is not an ``int`` (``None``, ``bool``, ``float`` and
    ``nan`` included), ``ValueError`` for one that is not above zero or is above
    ``at_most``.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer number of bytes, not {type(value).__name__}")
    if value <= 0:
        raise ValueError(f"{name} must be above zero, got {value!r}")
    if at_most is not None and value > at_most:
        raise ValueError(f"{name} may only lower the default of {at_most} bytes, got {value!r}")
    return value
