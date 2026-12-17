"""The pure half of the Web Bot Auth key-directory rules: the well-known path a key directory
is served at and its URL, the check that a value is the ASCII serialization of an https
origin, and the reading of what follows the origin in a Signature-Agent value. The Python
port of the pure parts of the Go oracle's ``internal/wbadir``.

The signers, the verifiers and the Broker purchase check reach these through
:mod:`fora_sdk.wba`, whose reader of a Signature-Agent value is built on them, and the
resolvers take the path from here, so the SDK states each once. Nothing here raises the
profile's errors: a check returns why a value is refused, and :mod:`fora_sdk.wba` turns that
into the typed refusal, so this module imports nothing from it.
"""

from __future__ import annotations

from ._hostref import HTTPS_PORT, MAX_PORT, MIN_PORT, _ip_literal_refusal

#: The well-known path a Web Bot Auth key directory is served at (RFC 8615, registered by
#: the Web Bot Auth draft). :mod:`fora_sdk.resolvers` exports it as ``WBA_DIRECTORY_PATH``.
PATH = "/.well-known/http-message-signatures-directory"


def url(origin: str) -> str:
    """The URL of the key directory served from ``origin``, a scheme and authority with no
    trailing slash: the URL a signer names, a verifier reports as ``key_directory``, and a
    resolver fetches (Go ``wbadir.URL``)."""
    return origin + PATH


def split_origin(value: str) -> tuple[str, str] | None:
    """``value`` cut into its origin, ``https://`` and the authority, and what follows it, at
    the first ``/``, ``?`` or ``#`` after the scheme; None when it does not start with
    ``https://``. Nothing is checked: the origin's rule is :func:`origin_refusal`, the rest's
    :func:`tail_refusal`."""
    if not value.startswith("https://"):
        return None
    rest = value[len("https://") :]
    end = next((i for i, c in enumerate(rest) if c in "/?#"), len(rest))
    return value[: len("https://") + end], rest[end:]


def tail_refusal(tail: str) -> str | None:
    """Why what follows an https origin in a Signature-Agent value names no key directory, or
    None when it is nothing or exactly the well-known path. The path is compared byte for
    byte, with no normalization. The reason is phrased to follow the quoted value."""
    if tail in ("", PATH):
        return None
    if "#" in tail:
        return "carries a fragment"
    if "?" in tail:
        return "carries a query"
    return f"names a path other than {PATH}"


_ASCII_LOW = 0x21
_ASCII_HIGH = 0x80


def origin_refusal(s: str) -> str | None:
    """Why ``s`` is not the ASCII serialization of an https origin, or None when it is one:
    ``https://`` then a lowercase host (an IP literal allowed, an IPv6 one in brackets) and,
    only when it is not 443, ``:port``. A host that ends in a dot is refused:
    ``agent.example.`` and ``agent.example`` name one host, and WG-01 §5.5 compares
    identifiers after the RFC 3986 normalization, which keeps the dot, so accepting it would
    give one key directory a second identity. The reason is phrased to follow the quoted
    value in a message; :func:`fora_sdk.wba.check_https_origin` states the rule for callers."""
    if not s.startswith("https://"):
        return "does not start with https://"
    rest = s[len("https://") :]
    if rest == "" or any(c in rest for c in "/?#@\\%"):
        return "carries more than a host and port"
    if any(ord(c) >= _ASCII_HIGH or ord(c) < _ASCII_LOW or "A" <= c <= "Z" for c in rest):
        return "is not a lowercase ASCII origin"
    host, port, has_port = _split_host_port(rest)
    if host is None:
        return "is not a host[:port]"
    bracketed = rest.startswith("[")
    if (_ip_literal_refusal(host) is not None) if bracketed else not _is_origin_host_name(host):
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
    """Split ``host[:port]`` as Go's URL parser does: a bracketed literal, which
    :func:`origin_refusal` holds to the bracket rule, or a host with at most one colon.
    Returns ``(None, "", False)`` for a value that is not one."""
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


def _is_origin_host_name(name: str) -> bool:
    """A lowercase registered name or IPv4 literal: letters, digits, '-', '.' and '_'
    only, with no empty label and no trailing dot."""
    if name == "" or name.startswith(".") or name.endswith(".") or ".." in name:
        return False
    return all(c.isascii() and (c.islower() or c.isdigit() or c in "-._") for c in name)
