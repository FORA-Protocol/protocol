"""The pure half of the Web Bot Auth key-directory rules: the well-known path a key directory
is served at, and the check that a value is the ASCII serialization of an https origin. The
Python port of the pure parts of the Go oracle's ``internal/wbadir``.

The signers, the verifiers and the Broker purchase check reach the check through
:mod:`fora_sdk.wba`, and the resolvers take the path from here, so the SDK states each once.
Nothing here raises the profile's errors: a check returns why a value is refused, and
:mod:`fora_sdk.wba` turns that into the typed refusal, so this module imports nothing from it.
"""

from __future__ import annotations

import ipaddress

from ._hostref import HTTPS_PORT, MAX_PORT, MIN_PORT

#: The well-known path a Web Bot Auth key directory is served at (RFC 8615, registered by
#: the Web Bot Auth draft). :mod:`fora_sdk.resolvers` exports it as ``WBA_DIRECTORY_PATH``.
PATH = "/.well-known/http-message-signatures-directory"

_ASCII_LOW = 0x21
_ASCII_HIGH = 0x80


def origin_refusal(s: str) -> str | None:
    """Why ``s`` is not the ASCII serialization of an https origin, or None when it is one:
    ``https://`` then a lowercase host (an IP literal allowed, an IPv6 one in brackets) and,
    only when it is not 443, ``:port``. The reason is phrased to follow the quoted value in a
    message; :func:`fora_sdk.wba.check_https_origin` states the rule for callers."""
    if not s.startswith("https://"):
        return "does not start with https://"
    rest = s[len("https://") :]
    if rest == "" or any(c in rest for c in "/?#@\\%"):
        return "carries more than a host and port"
    if any(ord(c) >= _ASCII_HIGH or ord(c) < _ASCII_LOW or "A" <= c <= "Z" for c in rest):
        return "is not a lowercase ASCII origin"
    host, port, has_port = _split_host_port(rest)
    if host is None or not (_is_ip(host) if ":" in host else _is_origin_host_name(host)):
        return "is not a host[:port]"
    return _port_refusal(port) if has_port else None


def _port_refusal(port: str) -> str | None:
    """Why ``port`` cannot appear in an origin: it is not a canonical number, or it spells
    out the default."""
    if not port.isdigit() or port[0] == "0" or not MIN_PORT <= int(port) <= MAX_PORT:
        return "carries an invalid port"
    if int(port) == HTTPS_PORT:
        return "spells out the default port"
    return None


def _split_host_port(rest: str) -> tuple[str | None, str, bool]:
    """Split ``host[:port]`` the way Go's URL parser does: a bracketed IPv6 literal, or a
    host with at most one colon. Returns ``(None, "", False)`` for a value that is not
    one."""
    if rest.startswith("["):
        close = rest.find("]")
        if close < 0:
            return None, "", False
        host, after = rest[1:close], rest[close + 1 :]
        if after == "":
            return (host or None), "", False
        if not after.startswith(":"):
            return None, "", False
        return (host or None), after[1:], True
    host, colon, port = rest.partition(":")
    if ":" in port:
        return None, "", False
    return (host or None), port, colon == ":"


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _is_origin_host_name(name: str) -> bool:
    """A lowercase registered name or IPv4 literal: letters, digits, '-', '.' and '_'
    only, with no empty label."""
    if name == "" or name.startswith(".") or ".." in name:
        return False
    return all(c.isascii() and (c.islower() or c.isdigit() or c in "-._") for c in name)
