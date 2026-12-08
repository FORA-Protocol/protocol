"""The proxy listener of the peer suites: the positive control of every proxy check.

``scripts/peer-suites.sh`` points every proxy variable at a listener the harness runs on the
peer's own address. No leg the SDK builds takes a proxy from the environment, so no leg may
connect to it; the ``peers`` fixture fails a test that does."""

from __future__ import annotations

import json
import socket
import threading
import time
from dataclasses import dataclass

import httpx
import pytest

from .peers import OUTSIDE, TLS_DIR, guarded_peer_address, leaf_names


class _Proxy:
    """A listener on the address the proxy variables name, which counts and closes every
    connection it accepts. Its one expected connection is the canary's (``canary``); no leg
    the SDK builds takes a proxy from the environment, so no leg may add to the count
    (``unused``)."""

    def __init__(self, address: tuple[str, int], variables: list[str]) -> None:
        self._socket = socket.create_server(address)
        self._lock = threading.Lock()
        self._count = 0
        self.address = f"{address[0]}:{address[1]}"
        #: The proxy variables ``scripts/peer-suites.sh`` sets to ``address``.
        self.variables = variables
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self._socket.accept()
            except OSError:
                return
            with self._lock:
                self._count += 1
            conn.close()

    def connections(self) -> int:
        """How many connections the listener accepted."""
        with self._lock:
            return self._count

    def canary(self, name: str) -> str | None:
        """The positive control of every proxy check: one request for ``name`` through a
        client that takes its proxy from the environment (``httpx.Client(trust_env=True)``),
        which the listener must count within a few seconds; otherwise the failure, which
        names the cause. The listener forwards nothing, so the request itself fails; only
        the count matters. Without it, a test process run without the proxy variables, or
        with a ``NO_PROXY`` that exempts the peer, would see no connection from any leg and
        pass every proxy check whatever the SDK did. The harness still reads no
        environment: the client does, as a leg that took a proxy would."""
        error: Exception | None = None
        try:
            with httpx.Client(trust_env=True, timeout=10) as client:
                client.get(f"https://{name}/")
        except httpx.HTTPError as exc:
            error = exc
        deadline = time.monotonic() + 5
        while self.connections() == 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        if self.connections() > 0:
            return None
        return (
            "a client that takes its proxy from the environment (httpx, trust_env=True) never "
            f"connected to the proxy listener at {self.address} (its request ended in {error!r}): "
            f"the test process must have {', '.join(self.variables)} set to "
            f"http://{self.address} and no NO_PROXY that exempts {name}; {OUTSIDE}"
        )


def _read_proxy_contract() -> tuple[int, list[str]]:
    """The proxy port and variable names ``scripts/peer-suites.sh`` writes to
    ``/peer-tls/proxy.json``, the channel the leaf and the test CA come through: the
    harness reads no environment."""
    try:
        contract = json.loads((TLS_DIR / "proxy.json").read_text())
        port, variables = int(contract["port"]), [str(v) for v in contract["variables"]]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        pytest.fail(f"no proxy contract at {TLS_DIR / 'proxy.json'} ({exc}); {OUTSIDE}")
    if port <= 0 or not variables:
        pytest.fail(f"{TLS_DIR / 'proxy.json'} gives port {port} and {variables}, want both")
    return port, variables


@dataclass
class _Listener:
    proxy: _Proxy | None = None
    failure: str | None = None


_LISTENER = _Listener()


def proxy_listener() -> _Proxy:
    """The process's proxy listener, started on first use on the peer's own address at the
    port ``/peer-tls/proxy.json`` gives, and checked by its canary before any leg runs. It
    is kept for the process: a later test fails with the same failure at once, instead of
    binding the port again."""
    if _LISTENER.proxy is None:
        port, variables = _read_proxy_contract()
        name = leaf_names()[0]
        _LISTENER.proxy = _Proxy((guarded_peer_address(name), port), variables)
        _LISTENER.failure = _LISTENER.proxy.canary(name)
    if _LISTENER.failure is not None:
        pytest.fail(_LISTENER.failure)
    return _LISTENER.proxy
