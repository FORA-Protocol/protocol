"""The ``refused`` fixture holds the reason of a refusal to the one the test names."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from fora_sdk import CallErrorFields
from fora_sdk.client import CallError, CallErrorKind

if TYPE_CHECKING:
    from harness.refusals import RefusedMatcher


def _refusal(reason: str) -> CallError:
    return CallError(CallErrorKind.REFUSED, "discover", CallErrorFields(status=403, reason=reason))


def test_a_refusal_for_the_named_reason_matches(refused: RefusedMatcher) -> None:
    with refused("expired") as caught:
        raise _refusal("expired")
    assert caught.value.reason == "expired"


def test_a_refusal_for_another_reason_fails_the_test(refused: RefusedMatcher) -> None:
    with pytest.raises(AssertionError), refused("expired"):
        raise _refusal("permission_denied")


def test_a_call_that_is_not_refused_fails_the_test(refused: RefusedMatcher) -> None:
    with pytest.raises(pytest.fail.Exception), refused("expired"):
        pass
