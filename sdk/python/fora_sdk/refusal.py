"""The refusal that carries a reason token (port of the Go oracle's helpers.RefusalError).

A token comes from the shared reason vocabulary (``sdk/parity/reasons.json`` in the
protocol repository). Go and TypeScript report the same token for the same refusal, so a
conformance corpus records it once and every SDK's replay compares it as it is.
"""

from __future__ import annotations


class RefusalError(Exception):
    """An operation refused, for the reason its ``reason`` token names.

    A refusal that is also another error is a subclass of both, so an ``except`` for that
    error still catches it. One that a face reports through its own error class is that
    error's ``__cause__``.
    """

    reason: str

    def __init__(self, reason: str, message: str, cause: BaseException | None = None) -> None:
        super().__init__(message)
        self.reason = reason
        #: The error that led to the refusal, when there is one (``__cause__``).
        self.__cause__ = cause


def refusal_reason(exc: BaseException | None) -> str:
    """Return the reason token of the first :class:`RefusalError` in ``exc``'s cause chain
    (``exc`` itself, then each ``__cause__``), or ``""`` when there is none. Port of the Go
    oracle's ``helpers.RefusalReason``. The walk stops at an error it has already seen, so
    a chain that cycles back on itself ends it.

    It reads only the SDK's own refusal tokens; a client error's ``reason_of()`` method
    answers in its own vocabulary, the peer's token or the failure class, and does not
    consult this one."""
    seen: set[int] = set()
    cur = exc
    while cur is not None and id(cur) not in seen:
        if isinstance(cur, RefusalError):
            return cur.reason
        seen.add(id(cur))
        cur = cur.__cause__
    return ""
