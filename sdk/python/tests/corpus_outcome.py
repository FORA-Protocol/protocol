"""The one outcome format of a conformance-corpus row (ADR-002), for every replay.

A row records ``accepted`` or ``refused:<token>``. :func:`outcome_of` renders an
exception the same way, so a replay compares it with the row as it is.
"""

from __future__ import annotations

from fora_sdk import refusal_reason


def outcome_of(exc: BaseException | None) -> str:
    """``exc`` as a row records it: ``refused:<token>`` with the token
    :func:`fora_sdk.refusal_reason` reads from its cause chain, or ``accepted`` when there
    is none."""
    reason = refusal_reason(exc)
    return f"refused:{reason}" if reason else "accepted"
