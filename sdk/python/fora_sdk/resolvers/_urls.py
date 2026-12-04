"""The URLs the resolvers build from a host, and the refusals of a deprecated scheme or port.

Pure string functions, apart from :func:`refuse_scheme_option`,
:func:`refuse_port_option` and :func:`wba_directory_target`, which raise.
They sit apart from the fetch and decode code
that reads the documents these URLs name.
"""

from __future__ import annotations

import json

from fora_sdk._hostref import _invalid_host
from fora_sdk.hosts import is_bare_host
from fora_sdk.refusal import RefusalError
from fora_sdk.resolvers import _ssrf
from fora_sdk.resolvers.errors import DirectoryUnavailableError, ResolverError
from fora_sdk.wire import WellKnownPath

WBA_DIRECTORY_PATH = "/.well-known/http-message-signatures-directory"

_DEFAULT_PORTS = ("", "443")
"""The values of the deprecated ``port`` argument :func:`refuse_port_option` accepts:
empty and ``"443"``, https's default."""


def wba_directory_url(scheme: str, host: str) -> str:
    """Build the full WBA identity-directory URL: ``scheme://host`` + the shared
    :data:`WBA_DIRECTORY_PATH`. An empty ``scheme`` defaults to ``https``.

    A PURE string function — the host arrives ALREADY-JOINED (any port-join / IPv6
    bracketing is the caller's concern), there is NO env read and NO scheme-in-host
    detection.
    It mirrors the sdk/go ``WBADirectoryURL`` oracle byte-for-byte, locked by the
    tri-replayed ``wba-url-vectors.json`` corpus.

    Its callers inside the SDK are
    :func:`~fora_sdk.resolvers.offer_key_cache.create_wba_offer_directory_fetch`, which
    hands it the domain an offer names, its own port included, and
    :func:`read_wba_directory` when it is given a domain. :class:`WBAKeyResolver` does
    NOT use it: that class's ``_fetch_directory`` seam receives an already-joined
    ``base`` and appends :data:`WBA_DIRECTORY_PATH` directly, so the paths reach the same
    URL by different routes. The tri-language corpus is what holds them to the same
    answer.
    """
    if scheme == "":
        scheme = "https"
    return f"{scheme}://{host}{WBA_DIRECTORY_PATH}"


def manifest_url(host: str) -> str:
    """The https URL of ``host``'s well-known manifest: the only scheme a manifest is
    read over."""
    return f"https://{host}{WellKnownPath}"


def _scheme_option_accepted(scheme: str) -> bool:
    """Report whether a deprecated ``scheme`` argument is accepted: empty, or https in any
    letter case, the scheme the guard allows (:func:`_ssrf.https_allowed`)."""
    return not scheme or _ssrf.https_allowed(scheme)


def refuse_scheme_option(
    scheme: str, op: str, error: type[ResolverError] = DirectoryUnavailableError
) -> None:
    """Refuse a deprecated ``scheme`` argument that names a scheme other than https.

    The readers, the well-known resolvers and the offer-directory fetch still take a
    ``scheme`` argument, deprecated and removed in 2.0. https is accepted in any letter
    case, and an empty value names no scheme and means https. Any other value raises
    ``error``, the face's own refusal
    (:class:`DirectoryUnavailableError` for the readers, the error the face's allow
    list raises for the two well-known faces), before anything is dialled, whatever
    client was injected, so no value of it reaches a plaintext peer. Its message is
    ``op``, the face, and then its cause's message. Its cause is a plain
    :class:`~fora_sdk.refusal.RefusalError` whose token is ``scheme_refused`` and whose
    message names the option: nothing is dialled and no guard check runs, so it is not
    the scheme guard's :class:`_ssrf.SchemeRefusedError`. Port of the Go oracle's
    ``refuseSchemeOption``.
    """
    if _scheme_option_accepted(scheme):
        return
    message = f"the scheme option {json.dumps(scheme)} is refused; the SDK dials https only"
    raise error(f"{op}: {message}") from RefusalError(_ssrf.SCHEME_REFUSED, message)


def refuse_port_option(port: str, op: str) -> None:
    """Refuse a deprecated ``port`` argument that names a port other than https's default.

    The offer-directory fetch still takes a ``port`` argument, deprecated and removed in
    2.0; the domain an offer names carries its own port when it needs one. An empty value
    or ``"443"`` is accepted. Any other value raises :class:`DirectoryUnavailableError`
    before anything is dialled, its message ``op`` and then its cause's, caused by a
    plain :class:`~fora_sdk.refusal.RefusalError` whose token is ``port_refused``. Port of
    the port arm of the Go oracle's ``refuseDirectoryOptions``.
    """
    if port in _DEFAULT_PORTS:
        return
    message = f"the port option {json.dumps(port)} is refused; the domain carries its own port"
    raise DirectoryUnavailableError(f"{op}: {message}") from RefusalError(
        _ssrf.PORT_REFUSED, message
    )


def wba_directory_target(url_or_domain: str, scheme: str) -> str:
    """The URL :func:`~fora_sdk.resolvers.read_wba_directory` reads, decided the way the
    Go and TypeScript readers decide it.

    A full URL carries its own scheme and is read as given; ``scheme`` is not read for
    it. A bare host is read over https at :data:`WBA_DIRECTORY_PATH`, after
    :func:`refuse_scheme_option` refuses any other ``scheme``. Anything else raises the
    invalid-host ``ValueError``.
    """
    if "://" in url_or_domain:
        return url_or_domain
    if not is_bare_host(url_or_domain):
        raise _invalid_host(url_or_domain, "neither a URL nor a bare host")
    refuse_scheme_option(scheme, "read WBA directory")
    return wba_directory_url("https", url_or_domain)
