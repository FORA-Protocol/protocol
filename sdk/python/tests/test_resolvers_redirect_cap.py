"""The guarded clients hold the shared redirect cap, and nothing raises it.

``guarded_client`` and ``guarded_async_client`` take no ``max_redirects``, but an httpx
client's cap is an attribute anyone may assign, so a client the SDK built could be told to
follow twenty redirects after the fact. These clients refuse a value above the shared cap
of five, when it is assigned, and a value that is no integer, which would never trip (``nan``
compares false with every count). A lower value is the caller's to set. The refusal at the
read itself is replayed through the ``ssrf-redirect`` corpus in ``test_peer_guarded_redirects.py``;
this is the assignment.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from harness.corpus import REDIRECT_CAP
from harness.trust_legs import FACTORIES

if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import Any


@pytest.mark.parametrize("make", [f for _, f in FACTORIES.values()], ids=FACTORIES.keys())
def test_a_guarded_client_starts_at_the_cap(make: Callable[..., Any]) -> None:
    assert make().max_redirects == REDIRECT_CAP


@pytest.mark.parametrize("value", [REDIRECT_CAP + 1, 20, 10**9], ids=lambda v: f"above-{v}")
@pytest.mark.parametrize("make", [f for _, f in FACTORIES.values()], ids=FACTORIES.keys())
def test_a_cap_above_the_shared_one_is_refused_and_leaves_the_client_as_it_was(
    make: Callable[..., Any], value: int
) -> None:
    client = make()
    with pytest.raises(ValueError, match="above the cap"):
        client.max_redirects = value
    assert client.max_redirects == REDIRECT_CAP


@pytest.mark.parametrize("value", [float("nan"), float("inf"), 2.5, True, "5", None], ids=repr)
@pytest.mark.parametrize("make", [f for _, f in FACTORIES.values()], ids=FACTORIES.keys())
def test_a_cap_that_is_not_an_integer_is_refused(make: Callable[..., Any], value: object) -> None:
    client = make()
    with pytest.raises(TypeError, match="max_redirects must be an int"):
        client.max_redirects = value
    assert client.max_redirects == REDIRECT_CAP


@pytest.mark.parametrize("make", [f for _, f in FACTORIES.values()], ids=FACTORIES.keys())
def test_a_lower_cap_can_be_set(make: Callable[..., Any]) -> None:
    client = make()
    client.max_redirects = 2
    assert client.max_redirects == 2
    client.max_redirects = REDIRECT_CAP
    assert client.max_redirects == REDIRECT_CAP
