"""``fora_sdk.refusal_reason`` ends on a cause chain that cycles back on itself.

A chain of two errors, each the other's ``__cause__``, is read to its end: with no refusal
in it the answer is ``""``, and with a refusal in it the answer is that refusal's token.
Each read runs in a daemon thread the test waits on for a bounded time, so a read that
loops round the cycle fails the test instead of hanging the suite.
"""

from __future__ import annotations

import threading

from fora_sdk import RefusalError, refusal_reason

#: How long a read may take before the test calls it a loop.
_BOUND_S = 5.0


def _read_within_bound(exc: BaseException) -> str:
    """``refusal_reason(exc)``, read in a daemon thread that must end within the bound."""
    answers: list[str] = []
    done = threading.Event()

    def read() -> None:
        answers.append(refusal_reason(exc))
        done.set()

    threading.Thread(target=read, daemon=True).start()
    assert done.wait(_BOUND_S), "refusal_reason did not end on a cycle in the cause chain"
    return answers[0]


def _cycle(first: BaseException, second: BaseException) -> BaseException:
    """``first``, once ``first`` and ``second`` are each the other's ``__cause__``."""
    first.__cause__, second.__cause__ = second, first
    return first


def test_a_cycle_with_no_refusal_reads_as_no_token() -> None:
    assert _read_within_bound(_cycle(ValueError("a"), ValueError("b"))) == ""


def test_a_cycle_with_a_refusal_reads_as_its_token() -> None:
    refusal = RefusalError("scheme_refused", "refused")
    assert _read_within_bound(_cycle(ValueError("a"), refusal)) == "scheme_refused"
