"""Shared pytest fixtures/paths for the sdk/python parity suites.

The parity suites assert sdk/python's `fora_sdk` L1 helpers against the SHARED
Go-oracle vectors (never against copied app fixtures — Core Invariant). This
module centralizes the on-disk locations of those shared corpora so every suite
resolves them the same way, mirroring the sdk/ts sibling's relative-path imports
(`../../go/helpers/testdata/*.json`, `../../../conformance/corpus/crossfield.json`).

MINIMAL by intent: this file exposes paths, a JSON loader, the fixture that clears the
SSRF environment (``ssrf_env``) and the one that closes, after every test, the loopback
clients the test left open (``tls_loopback.close_loopback_clients``). It creates no
package state and imports nothing from `fora_sdk`, so it never masks the module-missing
red the suites are meant to surface.
"""

from __future__ import annotations

import json
import pathlib
from typing import TYPE_CHECKING, Any

import pytest
from tls_loopback import close_loopback_clients

if TYPE_CHECKING:
    from collections.abc import Iterator

# sdk/python/tests/conftest.py -> repo root is parents[3]
# (tests -> python -> sdk -> <repo root>).
_REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]

GO_TESTDATA = _REPO_ROOT / "sdk" / "go" / "helpers" / "testdata"
# The fetching resolvers (WBA / well-known / endpoint) and their SSRF + revocation
# corpora live in the sdk/go/resolvers L2 package (the I/O layer, extracted from
# helpers). GO_TESTDATA stays the L1 crypto-vector home; this is its L2 sibling.
GO_RESOLVERS_TESTDATA = _REPO_ROOT / "sdk" / "go" / "resolvers" / "testdata"
# The transport tier's corpus home. A corpus lives with the tier that can produce it,
# and the Connect error envelope can only be captured from a real connect-go handler —
# which neither helpers nor resolvers may import, since both are Connect-free by
# contract. Third home, same rules: emitted by Go, replayed by all three.
GO_CONNECT_TESTDATA = _REPO_ROOT / "sdk" / "go" / "connect" / "testdata"
# The signing transport's corpus home. The signing window is a core face (core.Window,
# core.NewSigningTransport), and helpers may not import core, so its corpus is emitted
# from sdk/go/core. Fourth home, same rules.
GO_CORE_TESTDATA = _REPO_ROOT / "sdk" / "go" / "core" / "testdata"
CONFORMANCE_CORPUS = _REPO_ROOT / "conformance" / "corpus"


def load_json(path: pathlib.Path) -> Any:
    """Read+parse a shared corpus/vector file. Fails the test if it is absent.

    A missing vector file is a legitimate TDD-red signal for the two vectors the
    Go emitter has not yet produced (sign-request-vectors.json,
    acceptance-vectors.json); pytest surfaces the FileNotFoundError as a failure.
    """
    return json.loads(path.read_text())


# What decides a resolver's transport outcome from the environment, and so what a test of
# that outcome must not inherit from the shell that runs it. The SDK reads no switch, and
# no client the SDK builds reads the proxy variables: each sets ``trust_env=False``. A
# client a test injects, such as ``tls_loopback.loopback_client``, keeps httpx's default
# ``trust_env=True`` and reads them through ``urllib.request.getproxies``, so a
# developer's proxy could otherwise carry its request.
SSRF_ENV = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)


@pytest.fixture
def ssrf_env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    """Clear every variable in ``SSRF_ENV`` for one test and return ``monkeypatch``.
    ``monkeypatch`` restores the shell's values afterwards."""
    for name in SSRF_ENV:
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


@pytest.fixture(autouse=True)
def _close_loopback_clients() -> Iterator[None]:
    """Close, after every test, each loopback client the test built and left open."""
    yield
    close_loopback_clients()
