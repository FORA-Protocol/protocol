"""The refusal matcher: ``refused(reason)``."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

import pytest

from fora_sdk.client import CallError

if TYPE_CHECKING:
    from _pytest.raises import RaisesExc


#: What the ``refused`` fixture gives: ``refused("reason", error=CallError)``.
RefusedMatcher = Callable[..., Any]


def reason_of(error: BaseException) -> str | None:
    """The refusal token ``error`` carries: a client call's most specific machine-readable
    reason, or the ``reason`` of any other typed refusal."""
    if isinstance(error, CallError):
        return error.reason_of()
    reason = getattr(error, "reason", None)
    return reason if isinstance(reason, str) else None


def refused(
    reason: str, error: type[BaseException] | tuple[type[BaseException], ...] = CallError
) -> RaisesExc[BaseException]:
    """A ``pytest.raises`` that expects ``error`` (by default a client call's ``CallError``)
    carrying the refusal token ``reason``: a refusal for a different reason fails the test."""
    return pytest.raises(error, check=lambda caught: reason_of(caught) == reason)
