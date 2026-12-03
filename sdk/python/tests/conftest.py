"""The pytest fixtures the Python SDK suites share."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from harness.loopback import close_loopback_clients
from harness.ssrf_env import SSRF_ENV
from harness.wba01_pending import Wba01Observer, check_marked_items_request_the_fixture

if TYPE_CHECKING:
    from collections.abc import Iterator


@pytest.fixture
def ssrf_env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    """Clear every variable in ``SSRF_ENV`` for one test and return ``monkeypatch``, for a
    test that drives a client the SDK builds by default, so the developer's shell cannot
    decide its verdict. ``monkeypatch`` restores the shell's values afterwards."""
    for name in SSRF_ENV:
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


@pytest.fixture(autouse=True)
def _close_loopback_clients() -> Iterator[None]:
    """Close, after every test, each loopback client the test built and left open."""
    yield
    close_loopback_clients()


@pytest.fixture
def wba01(request: pytest.FixtureRequest) -> Iterator[Wba01Observer]:
    """The observer a test over a Web Bot Auth -01 row reports its outcome to."""
    observer = Wba01Observer.for_node(request.node)
    yield observer
    observer.check_observed()


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "wba01(key): a test over a pending Web Bot Auth -01 row")


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    check_marked_items_request_the_fixture(items)
