"""The TLS trust and the environment policy of every HTTP client the SDK builds.

One module decides both, so no leg the SDK builds trusts differently from another.
``verify`` is the caller's trust parameter: an ``ssl.SSLContext`` whose roots replace
httpx's default, which is certifi's bundle. ``trust_env=False``, on the transport and on
the client, means the SDK reads no environment variable for them: not ``SSL_CERT_FILE``
or ``SSL_CERT_DIR``, and no ``HTTP_PROXY``, ``HTTPS_PROXY`` or ``ALL_PROXY``. A client a
caller injects is the caller's own, and none of this applies to it.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import httpx

if TYPE_CHECKING:
    import ssl


def tls_transport(verify: ssl.SSLContext | None) -> httpx.HTTPTransport:
    """A transport that trusts ``verify``'s roots, or certifi's when it is None."""
    return httpx.HTTPTransport(verify=True if verify is None else verify, trust_env=False)


def tls_async_transport(verify: ssl.SSLContext | None) -> httpx.AsyncHTTPTransport:
    """The async twin of :func:`tls_transport`."""
    return httpx.AsyncHTTPTransport(verify=True if verify is None else verify, trust_env=False)


def plain_client(verify: ssl.SSLContext | None, **httpx_kwargs: Any) -> httpx.Client:
    """An unguarded client on :func:`tls_transport`; the keywords go to ``httpx.Client``."""
    return httpx.Client(transport=tls_transport(verify), trust_env=False, **httpx_kwargs)


def plain_async_client(verify: ssl.SSLContext | None, **httpx_kwargs: Any) -> httpx.AsyncClient:
    """The async twin of :func:`plain_client`."""
    return httpx.AsyncClient(transport=tls_async_transport(verify), trust_env=False, **httpx_kwargs)
