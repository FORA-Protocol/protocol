"""The SSRF environment a test runs under: the proxy variables a client the test builds
must not inherit, and the system resolver's answer, as a test chooses it.

``conftest.py`` turns :data:`SSRF_ENV` into the ``ssrf_env`` fixture."""

from __future__ import annotations

import socket
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import pytest

#: The proxy variables httpx reads through ``urllib.request.getproxies`` for a client
#: built with its default ``trust_env=True`` and no transport of its own. No client the
#: SDK builds reads them: each sets ``trust_env=False``. A client a test injects, such as
#: the harness's ``loopback_client``, keeps the default, so a developer's proxy could
#: carry its request unless the test clears them.
SSRF_ENV = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)

_REAL_GETADDRINFO = socket.getaddrinfo

#: An answer that names no address: the resolver returns an empty list.
NO_ADDRESS = "<no address>"

#: No answer: the resolver fails as it does for a name that does not exist.
NO_ANSWER = "<no answer>"


def answer_dns(monkeypatch: pytest.MonkeyPatch, answers: dict[str, str]) -> list[str]:
    """Make the system resolver (``socket.getaddrinfo``), which the SDK's guard asks for a
    name's addresses, answer each name in ``answers`` with its address, exactly as written
    (an IPv6 zone is kept, which the resolver of some platforms drops from a literal), or
    with :data:`NO_ADDRESS` or :data:`NO_ANSWER`, and resolve every other name for real,
    until the test ends. Nothing in the SDK is replaced. Returns the list of every name
    asked, in order."""
    asked: list[str] = []

    def getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
        asked.append(host)
        address = answers.get(host)
        if address is None:
            return _REAL_GETADDRINFO(host, port, *args, **kwargs)
        if address == NO_ADDRESS:
            return []
        if address == NO_ANSWER:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        if ":" in address:
            return [
                (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, port, 0, 0))
            ]
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, port))]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    return asked
