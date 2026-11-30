"""The TLS trust and the environment policy of every HTTP client the SDK builds.

One module decides both, so no leg the SDK builds trusts differently from another.
``verify`` is the caller's trust parameter: an ``ssl.SSLContext`` whose roots replace
httpx's default, which is certifi's bundle. It replaces the roots and nothing else: a
value that is not an ``ssl.SSLContext`` (``False`` included) raises ``TypeError``, and a
context whose ``verify_mode`` is not ``CERT_REQUIRED`` or whose ``check_hostname`` is off
raises ``ValueError``, so the parameter can never turn verification off. A context that
holds no certificate names no root to verify a peer against, and raises ``ValueError``
too, instead of being dialled with roots that trust nothing. A context loads the
certificates of a ``capath`` directory only when one is used, so a context whose roots are
only such a directory holds none when the client is built; load them with ``cafile`` or
``cadata``. httpcore sets the ALPN protocols on the context it is given, at each
connection, so the context should be one made for the SDK, not one another client also
uses.
``trust_env=False``, on the transport and on the client, means the SDK reads no
environment variable for them: not ``SSL_CERT_FILE`` or ``SSL_CERT_DIR``, and no
``HTTP_PROXY``, ``HTTPS_PROXY`` or ``ALL_PROXY``. A client a caller injects is the caller's
own, and none of this applies to it.
"""

from __future__ import annotations

import ssl
from typing import Any

import httpx


def _roots(verify: ssl.SSLContext | None) -> ssl.SSLContext | bool:
    """httpx's ``verify`` for the trust parameter: ``True`` (certifi) for None, else the
    context, refused unless it checks the peer's certificate and hostname and holds at
    least one certificate."""
    if verify is None:
        return True
    if not isinstance(verify, ssl.SSLContext):
        raise TypeError(f"verify must be an ssl.SSLContext or None, not {type(verify).__name__}")
    if verify.verify_mode != ssl.CERT_REQUIRED or not verify.check_hostname:
        raise ValueError(
            "verify must check the peer: verify_mode CERT_REQUIRED and check_hostname True"
        )
    if verify.cert_store_stats()["x509"] == 0:
        raise ValueError("verify names no certificate: its context holds no root to verify a peer")
    return verify


def tls_transport(verify: ssl.SSLContext | None) -> httpx.HTTPTransport:
    """A transport that trusts ``verify``'s roots, or certifi's when it is None."""
    return httpx.HTTPTransport(verify=_roots(verify), trust_env=False)


def tls_async_transport(verify: ssl.SSLContext | None) -> httpx.AsyncHTTPTransport:
    """The async twin of :func:`tls_transport`."""
    return httpx.AsyncHTTPTransport(verify=_roots(verify), trust_env=False)


def plain_client(verify: ssl.SSLContext | None, **httpx_kwargs: Any) -> httpx.Client:
    """An unguarded client on :func:`tls_transport`; the keywords go to ``httpx.Client``."""
    return httpx.Client(transport=tls_transport(verify), trust_env=False, **httpx_kwargs)


def plain_async_client(verify: ssl.SSLContext | None, **httpx_kwargs: Any) -> httpx.AsyncClient:
    """The async twin of :func:`plain_client`."""
    return httpx.AsyncClient(transport=tls_async_transport(verify), trust_env=False, **httpx_kwargs)
