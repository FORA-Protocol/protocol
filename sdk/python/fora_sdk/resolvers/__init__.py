"""FORA SDK fetching resolver faces (reference-implementation ADR-020 §4).

These are the FIRST IO in the Python SDK, so they live OUTSIDE ``fora_sdk.core``
(which keeps its httpx-ban / IO-free guard green) in this dedicated package. Three
fetching faces port the Go oracle — a well-known JWKS key resolver, a host-keyed
well-known endpoint resolver, and the WBA identity-directory resolver +
revocation poller — and the readers that fetch and strictly check each document
the protocol defines (:mod:`fora_sdk.resolvers.documents`), alongside the typed
exceptions that preserve the oracle's errors.Is-DISTINCT fail-closed
taxonomy. The static face stays in
:mod:`fora_sdk.keyresolver` (:class:`~fora_sdk.keyresolver.StaticKeyResolver`).
"""

from __future__ import annotations

from fora_sdk.resolvers._http import (
    async_ssrf_guard,
    guarded_async_client,
    guarded_client,
    ssrf_guard,
)
from fora_sdk.resolvers._ssrf import SsrfError, blocked_address
from fora_sdk.resolvers.documents import (
    MANIFEST_MEDIA_TYPE,
    WBA_DIRECTORY_MEDIA_TYPE,
    WBA_DIRECTORY_PATH,
    Document,
    LicenseDocument,
    read_license_document,
    read_manifest,
    read_revocation_list,
    read_wba_directory,
    wba_directory_url,
)
from fora_sdk.resolvers.errors import (
    DigestMismatchError,
    DirectoryResponseUnsignedError,
    DirectoryUnavailableError,
    DocumentNotFoundError,
    EndpointRefusedError,
    ExchangeNotPermittedError,
    KeyExpiredError,
    KeyRevokedError,
    ManifestNotExchangeError,
    ManifestUnusableError,
    ManifestVersionRefusedError,
    MediaTypeRefusedError,
    NoEndpointError,
    RedirectRefusedError,
    ResolverError,
    RevocationUnevaluatedError,
    UnknownKeyError,
)
from fora_sdk.resolvers.offer_key_cache import (
    CachedOfferKeyResolver,
    DirectoryFetch,
    create_wba_offer_directory_fetch,
)
from fora_sdk.resolvers.registration_requirements import (
    RegistrationRequirements,
    WellKnownRequirementsReader,
)
from fora_sdk.resolvers.wba import (
    WBAKeyResolver,
    WBAKeyResolverOptions,
    active_ed25519_key,
    active_ed25519_key_screened,
    active_ed25519_key_with_expiry,
    active_ed25519_key_with_expiry_screened,
)
from fora_sdk.resolvers.wellknown import WellKnownEndpointResolver, WellKnownKeyResolver

__all__ = [
    "MANIFEST_MEDIA_TYPE",
    "WBA_DIRECTORY_MEDIA_TYPE",
    "WBA_DIRECTORY_PATH",
    "CachedOfferKeyResolver",
    "DigestMismatchError",
    "DirectoryFetch",
    "DirectoryResponseUnsignedError",
    "DirectoryUnavailableError",
    "Document",
    "DocumentNotFoundError",
    "EndpointRefusedError",
    "ExchangeNotPermittedError",
    "KeyExpiredError",
    "KeyRevokedError",
    "LicenseDocument",
    "ManifestNotExchangeError",
    "ManifestUnusableError",
    "ManifestVersionRefusedError",
    "MediaTypeRefusedError",
    "NoEndpointError",
    "RedirectRefusedError",
    "RegistrationRequirements",
    "ResolverError",
    "RevocationUnevaluatedError",
    "SsrfError",
    "UnknownKeyError",
    "WBAKeyResolver",
    "WBAKeyResolverOptions",
    "WellKnownEndpointResolver",
    "WellKnownKeyResolver",
    "WellKnownRequirementsReader",
    "active_ed25519_key",
    "active_ed25519_key_screened",
    "active_ed25519_key_with_expiry",
    "active_ed25519_key_with_expiry_screened",
    "async_ssrf_guard",
    "blocked_address",
    "create_wba_offer_directory_fetch",
    "guarded_async_client",
    "guarded_client",
    "read_license_document",
    "read_manifest",
    "read_revocation_list",
    "read_wba_directory",
    "ssrf_guard",
    "wba_directory_url",
]
