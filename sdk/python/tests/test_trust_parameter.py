"""The trust parameter replaces the TLS roots and can never turn verification off.

``verify=`` is an ``ssl.SSLContext`` whose roots replace certifi's. httpx reads ``False``
as "verify nothing", and a context with ``CERT_NONE`` or no hostname check verifies
nothing either, so each public entry point that takes ``verify=`` refuses them when it
builds its client: a value that is not a context with ``TypeError``, a context that is not
``CERT_REQUIRED`` with ``check_hostname`` on with ``ValueError``. No peer is needed,
because the refusal comes before any dial. Go's ``RootCAs`` pool and TypeScript's ``ca``
can only name roots, so neither has this case. A context is never judged by the
certificates it has loaded: one whose roots are a ``capath`` directory loads them only when
one is used, so it holds none when the client is built, and every entry point accepts it.
The peer suite (``test_peer_trust.py``) proves that an accepted context is the one each leg
trusts.
"""

from __future__ import annotations

import asyncio
import ssl
from typing import TYPE_CHECKING, Any

import pytest
from wire.models import License

import fora_sdk.client
import fora_sdk.sync
from fora_sdk.client import ClientConfig
from fora_sdk.resolvers import (
    WellKnownEndpointResolver,
    WellKnownKeyResolver,
    WellKnownRequirementsReader,
    async_ssrf_guard,
    create_wba_offer_directory_fetch,
    guarded_async_client,
    guarded_client,
    read_license_document,
    read_manifest,
    read_revocation_list,
    read_wba_directory,
    ssrf_guard,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

_CONFIG = ClientConfig(base_url="https://exchange.test")


def _client_face(cls: type) -> Callable[[Any], Any]:
    return lambda v: cls(_CONFIG, verify=v)


def _client_faces() -> dict[str, Callable[[Any], Any]]:
    return {
        f"{module.__name__}.{name}": _client_face(getattr(module, name))
        for module in (fora_sdk.client, fora_sdk.sync)
        for name in ("Client", "BrokerClient", "CatalogClient", "AdminClient")
    }


# Every public entry point that builds its own client from ``verify``. The readers build
# theirs per read, so the refusal comes from the call.
ENTRY_POINTS: dict[str, Callable[[Any], Any]] = {
    "ssrf_guard": lambda v: ssrf_guard(verify=v),
    "async_ssrf_guard": lambda v: async_ssrf_guard(verify=v),
    "guarded_client": lambda v: guarded_client(verify=v),
    "guarded_async_client": lambda v: guarded_async_client(verify=v),
    "WellKnownKeyResolver": lambda v: WellKnownKeyResolver("https://jwks.test/k", verify=v),
    "WellKnownEndpointResolver": lambda v: WellKnownEndpointResolver(verify=v),
    "WellKnownRequirementsReader": lambda v: WellKnownRequirementsReader(verify=v),
    "create_wba_offer_directory_fetch": lambda v: create_wba_offer_directory_fetch(verify=v),
    "read_manifest": lambda v: read_manifest("publisher.test", verify=v),
    "read_wba_directory": lambda v: read_wba_directory("publisher.test", verify=v),
    "read_revocation_list": lambda v: read_revocation_list("https://publisher.test/r", verify=v),
    "read_license_document": lambda v: read_license_document(
        License(uri="https://publisher.test/l", uri_digest="sha256:" + "0" * 64), verify=v
    ),
    **_client_faces(),
}

# The readers dial when they accept, so only the entry points that build a client without
# using it are driven with an accepted context.
CONSTRUCTORS = {k: v for k, v in ENTRY_POINTS.items() if not k.startswith("read_")}


def _context_without_checks() -> ssl.SSLContext:
    """What httpx builds for ``verify=False``: no certificate check, no hostname check."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _context_without_hostname_check() -> ssl.SSLContext:
    """A context that checks the chain but accepts a certificate for any name."""
    context = ssl.create_default_context()
    context.check_hostname = False
    return context


def _context_with_optional_certificate() -> ssl.SSLContext:
    """A context whose certificate mode is not ``CERT_REQUIRED``, with the hostname check."""
    context = ssl.create_default_context()
    context.verify_mode = ssl.CERT_OPTIONAL
    return context


NOT_A_CONTEXT = {"False": False, "True": True, "a CA file path": "/etc/ssl/cert.pem"}
UNCHECKED_CONTEXTS = {
    "CERT_NONE": _context_without_checks,
    "no hostname check": _context_without_hostname_check,
    "CERT_OPTIONAL": _context_with_optional_certificate,
}


def _close(built: Any) -> None:
    """Close what an entry point built, sync or async; a fetch function holds nothing to
    close here."""
    if hasattr(built, "aclose"):
        asyncio.run(built.aclose())
    elif hasattr(built, "close"):
        built.close()


@pytest.mark.parametrize("value", NOT_A_CONTEXT.values(), ids=NOT_A_CONTEXT.keys())
@pytest.mark.parametrize("entry", ENTRY_POINTS.values(), ids=ENTRY_POINTS.keys())
def test_a_value_that_is_not_a_context_is_refused(
    entry: Callable[[Any], Any], value: object
) -> None:
    with pytest.raises(TypeError, match=r"verify must be an ssl\.SSLContext or None"):
        entry(value)


@pytest.mark.parametrize("make", UNCHECKED_CONTEXTS.values(), ids=UNCHECKED_CONTEXTS.keys())
@pytest.mark.parametrize("entry", ENTRY_POINTS.values(), ids=ENTRY_POINTS.keys())
def test_a_context_that_does_not_check_the_peer_is_refused(
    entry: Callable[[Any], Any], make: Callable[[], ssl.SSLContext]
) -> None:
    with pytest.raises(ValueError, match="verify must check the peer"):
        entry(make())


@pytest.mark.parametrize("entry", CONSTRUCTORS.values(), ids=CONSTRUCTORS.keys())
def test_a_context_whose_roots_are_a_capath_directory_is_accepted(
    entry: Callable[[Any], Any], tmp_path: Path
) -> None:
    # The layout a distribution's default context reads its roots from: a directory that
    # OpenSSL loads lazily, so the context holds no certificate when the client is built.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(capath=str(tmp_path))
    assert context.cert_store_stats()["x509"] == 0
    _close(entry(context))


@pytest.mark.parametrize("entry", CONSTRUCTORS.values(), ids=CONSTRUCTORS.keys())
def test_a_context_that_checks_the_peer_is_accepted(entry: Callable[[Any], Any]) -> None:
    _close(entry(ssl.create_default_context()))
    _close(entry(None))
