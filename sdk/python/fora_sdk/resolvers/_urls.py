"""The URLs the resolvers build from a host, and the reading of a directory reference.

Pure string functions, apart from :func:`directory_base` and :func:`wba_directory_target`,
which raise. They sit apart from the fetch and decode code that reads the documents these
URLs name.
"""

from __future__ import annotations

import re
import urllib.parse

from fora_sdk._hostref import MAX_PORT, _invalid_host
from fora_sdk.hosts import is_bare_domain
from fora_sdk.resolvers import _ssrf
from fora_sdk.wire import WellKnownPath

WBA_DIRECTORY_PATH = "/.well-known/http-message-signatures-directory"


def wba_directory_url(scheme: str, host: str) -> str:
    """Build the full WBA identity-directory URL: ``scheme://host`` + the shared
    :data:`WBA_DIRECTORY_PATH`. An empty ``scheme`` defaults to ``https``.

    A PURE string function — the host arrives ALREADY-JOINED (any port-join / IPv6
    bracketing is the caller's concern), there is NO env read and NO scheme-in-host
    detection.
    It mirrors the sdk/go ``WBADirectoryURL`` oracle byte-for-byte, locked by the
    tri-replayed ``wba-url-vectors.json`` corpus.

    Its callers inside the SDK are
    :class:`~fora_sdk.resolvers.offer_key_cache.CachedOfferKeyResolver`, which hands it
    the domain an offer names, its own port included, and :func:`read_wba_directory` when
    it is given a domain. :class:`WBAKeyResolver` does NOT use it: that class's
    ``_fetch_directory`` seam receives an already-joined ``base`` and appends
    :data:`WBA_DIRECTORY_PATH` directly, so the paths reach the same URL by different
    routes. The tri-language corpus is what holds them to the same answer.
    """
    if scheme == "":
        scheme = "https"
    return f"{scheme}://{host}{WBA_DIRECTORY_PATH}"


def manifest_url(host: str) -> str:
    """The https URL of ``host``'s well-known manifest: the only scheme a manifest is
    read over."""
    return f"https://{host}{WellKnownPath}"


def wba_directory_target(url_or_domain: str) -> str:
    """The URL :func:`~fora_sdk.resolvers.read_wba_directory` reads, decided the way the
    Go and TypeScript readers decide it.

    A full URL is read as given; the read refuses it unless it is https. A bare host, a
    host as the wire carries one (:func:`~fora_sdk.hosts.is_bare_domain`, a port allowed,
    the rule Go's ``ParseHost`` applies), is read over https at
    :data:`WBA_DIRECTORY_PATH`. Anything else raises the invalid-host ``ValueError``.
    """
    if "://" in url_or_domain:
        return url_or_domain
    if not is_bare_domain(url_or_domain):
        raise _invalid_host(url_or_domain, "neither a URL nor a bare host")
    return wba_directory_url("https", url_or_domain)


_AUTHORITY = re.compile(
    r"(?P<name>\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._~%!$&'()*+,;=\-\u0080-\U0010ffff]+)"
    r"(?::(?P<port>[0-9]{1,5}))?"
)


def directory_base(ref: str) -> tuple[str, str]:
    """Normalize a directory reference, a bare host (with an optional port) or an https
    origin, into an ``https://host`` base and its host key.

    A key directory is fetched over https alone, so a reference that names another scheme
    raises :class:`~fora_sdk.resolvers._ssrf.SchemeRefusedError` (``scheme_refused``); one
    whose authority forms no host, such as a bare IPv6 literal, raises the
    ``malformed_url`` refusal; and one that carries credentials, a path, a query or a
    fragment, or that is an inline ``data:`` document, raises ``ValueError``. Port of the
    Go oracle's ``directoryBase``: the scheme is refused once, on the parsed reference, so
    an ``ftp://`` origin and a ``data:`` URI reach the same verdict class.
    """
    candidate = ref if "://" in ref else f"https://{ref}"
    try:
        parts = urllib.parse.urlsplit(candidate)
    except ValueError as exc:
        raise _ssrf.malformed_url(exc) from exc
    _ssrf.require_https(parts.scheme)
    if "@" in parts.netloc:
        raise ValueError("directory reference carries credentials")
    host = _checked_authority(parts.netloc)
    if parts.path not in ("", "/") or parts.query or parts.fragment or "#" in candidate:
        raise ValueError(
            "a directory reference is an origin or a bare host, without a path, query or fragment"
        )
    return f"https://{host}", host


def _checked_authority(netloc: str) -> str:
    """``netloc`` when it is a ``host[:port]`` a dial reads as it is written, else the
    ``malformed_url`` refusal for an authority that forms no host or has a bad port."""
    found = _AUTHORITY.fullmatch(netloc)
    if found is None or int(found["port"] or 0) > MAX_PORT:
        raise _ssrf.malformed_url(ValueError(f"{netloc!r} is not a host[:port]"))
    return netloc
