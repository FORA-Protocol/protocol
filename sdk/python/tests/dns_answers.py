"""The system resolver's answer, as a test chooses it.

The SDK's guard asks the system resolver (``socket.getaddrinfo``) for a name's addresses
and refuses a reserved one. :func:`answer_dns` makes the resolver answer chosen names with
chosen addresses, exactly as written: an IPv6 zone is kept, which the resolver of some
platforms drops from a literal. Nothing in the SDK is replaced. It imports nothing from
``fora_sdk``.
"""

from __future__ import annotations

import socket
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import pytest

_REAL_GETADDRINFO = socket.getaddrinfo


def answer_dns(monkeypatch: pytest.MonkeyPatch, answers: dict[str, str]) -> list[str]:
    """Answer each name in ``answers`` with its address and resolve every other name for
    real, until the test ends. Returns the list of every name asked, in order."""
    asked: list[str] = []

    def getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
        asked.append(host)
        address = answers.get(host)
        if address is None:
            return _REAL_GETADDRINFO(host, port, *args, **kwargs)
        if ":" in address:
            return [
                (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, port, 0, 0))
            ]
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, port))]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    return asked
