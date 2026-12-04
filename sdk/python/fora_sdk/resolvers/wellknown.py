"""The two well-known fetching faces.

``WellKnownKeyResolver`` reads one fixed JWKS URL, keyed by kid; the JWKS doc is
the ad-hoc kid-carrying ``{"keys":[{"kid","kty":"OKP","crv":"Ed25519","x"}]}``
shape (NOT the gen ``JsonWebKey``/``WellKnownManifest`` schemas, which carry no
kid and no JWK-set — decoding through them would resolve ZERO keys). Extraction
is SKIP-NOT-FAIL: a key with an empty kid, a non-OKP/Ed25519 type, or a
wrong-length ``x`` is skipped and one bad key never fails the whole set.

``WellKnownEndpointResolver`` is host-keyed: it fetches
``{scheme}://{host}/.well-known/fora.json``, refuses the document unless its
``ver`` carries a recognised major (``ManifestVersionRefusedError``), then reads
the ``endpoint`` field (ignoring unknown fields). The version gate is this
face's alone — the key face reads a JWKS document that carries no manifest
version. Both port the Go oracle's lazy-fetch + TTL cache +
single-flight coalescing and its fail-closed taxonomy.

Each face's default client follows its URL's provenance, as the Go oracle's
``WellKnownOptions.HTTP`` does. The key face's URL is fixed and operator-chosen, so it
defaults to the plain :func:`~fora_sdk.resolvers._http.default_client`. The endpoint
face's host is an ``Offer.exchange`` domain another party chose, so it defaults to the
SSRF-guarded :func:`~fora_sdk.resolvers._http.guarded_client`. An ``http=`` client
replaces either default, is used as given and is the caller's responsibility
(AGENTS.md, "SDK code"); ``verify=`` replaces the TLS roots a default
client trusts (certifi's), and is not applied to a client passed as ``http=``.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from fora_sdk._deprecation import deprecated_arguments
from fora_sdk._endpoint_rule import endpoint_refusal
from fora_sdk._hostref import _invalid_host
from fora_sdk.b64 import b64url_decode_strict
from fora_sdk.hosts import is_bare_host
from fora_sdk.resolvers._fetch import fetch_strict
from fora_sdk.resolvers._http import default_client, guarded_client
from fora_sdk.resolvers._urls import manifest_url, refuse_scheme_option
from fora_sdk.resolvers.documents import fetch_manifest
from fora_sdk.resolvers.errors import (
    DirectoryUnavailableError,
    EndpointRefusedError,
    ManifestVersionRefusedError,
    NoEndpointError,
)
from fora_sdk.wire import manifest_version_refusal

if TYPE_CHECKING:
    import ssl

    import httpx

_ED25519_PUBLIC_KEY_BYTES = 32
_DEFAULT_TTL = timedelta(minutes=5)

NowFn = Callable[[], datetime]
AllowFn = Callable[[str], bool]


def _now_utc() -> datetime:
    return datetime.now(UTC)


def ed25519_keys_from_jwks(doc: object) -> dict[str, bytes]:
    """Extract the Ed25519 public keys (keyed by kid) from a parsed JWKS doc."""
    out: dict[str, bytes] = {}
    if not isinstance(doc, dict):
        return out
    keys = doc.get("keys")
    if not isinstance(keys, list):
        return out
    for entry in keys:
        extracted = _extract_ed25519(entry)
        if extracted is not None:
            out[extracted[0]] = extracted[1]
    return out


def _extract_ed25519(entry: object) -> tuple[str, bytes] | None:
    if not isinstance(entry, dict):
        return None
    kid = entry.get("kid")
    x = entry.get("x")
    if not isinstance(kid, str) or kid == "" or not isinstance(x, str):
        return None
    if entry.get("kty") != "OKP" or entry.get("crv") != "Ed25519":
        return None
    try:
        # JWK OKP `x` is UNPADDED base64url (RFC 8037); reject padding / the
        # standard alphabet to match Go's go-jose JWKS parse (RawURLEncoding).
        raw = b64url_decode_strict(x)
    except ValueError:
        return None
    if len(raw) != _ED25519_PUBLIC_KEY_BYTES:
        return None
    return kid, raw


class WellKnownKeyResolver:
    """Lazily fetch the JWKS at ``url`` and cache resolved keys with a TTL.

    ``http`` defaults to :func:`~fora_sdk.resolvers._http.default_client`, built with
    ``verify``. A client passed as ``http`` is used as given and is the caller's
    responsibility (AGENTS.md, "SDK code")."""

    def __init__(
        self,
        url: str,
        *,
        ttl: timedelta = _DEFAULT_TTL,
        now: NowFn = _now_utc,
        http: httpx.Client | None = None,
        allow: AllowFn | None = None,
        verify: ssl.SSLContext | None = None,
    ) -> None:
        self._url = url
        self._ttl = ttl if ttl > timedelta(0) else _DEFAULT_TTL
        self._now = now
        self._http = http if http is not None else default_client(verify=verify)
        self._allow = allow
        self._lock = threading.Lock()
        self._cache: dict[str, bytes] = {}
        self._cache_exp: datetime | None = None

    def resolve(self, keyid: str, directory: str = "") -> bytes | None:  # noqa: ARG002 - one fixed JWKS answers for every directory
        """Return the public key for ``keyid``, or None (unknown key miss).

        ``directory`` is the key directory a verified signature names (see
        :class:`~fora_sdk.keyresolver.KeyResolver`). This resolver reads one fixed URL,
        so it answers from that whatever the directory.

        Raises DirectoryUnavailableError on a fetch/decode failure — a fail-closed
        halt DISTINCT from the None miss a composite treats as "fall through".
        """
        if self._allow is not None and not self._allow(keyid):
            return None
        hit = self._cached(keyid)
        if hit is not None:
            return hit
        self._refresh()
        return self._cached(keyid)

    def _cached(self, keyid: str) -> bytes | None:
        exp = self._cache_exp
        if exp is None or self._now() > exp:
            return None
        return self._cache.get(keyid)

    def _refresh(self) -> None:
        with self._lock:
            exp = self._cache_exp
            if exp is not None and self._now() <= exp:
                return  # another thread refreshed while we waited on the lock
            body = fetch_strict(self._http, self._url)
            try:
                parsed = json.loads(body)
            except ValueError as exc:
                raise DirectoryUnavailableError(f"jwks decode {self._url}") from exc
            self._cache = ed25519_keys_from_jwks(parsed)
            self._cache_exp = self._now() + self._ttl


class WellKnownEndpointResolver:
    """Host-keyed resolver of an Exchange domain to its self-advertised endpoint.

    ``http`` defaults to :func:`~fora_sdk.resolvers._http.guarded_client`, built once
    for this resolver with ``verify``: the host is request-derived, so the SSRF address
    guard and the https-only scheme guard apply to that default. A client passed as ``http``
    is used as given and is the caller's responsibility (AGENTS.md, "SDK code").
    """

    @deprecated_arguments("scheme")
    def __init__(
        self,
        *,
        ttl: timedelta = _DEFAULT_TTL,
        scheme: str = "https",
        now: NowFn = _now_utc,
        http: httpx.Client | None = None,
        allow: AllowFn | None = None,
        verify: ssl.SSLContext | None = None,
    ) -> None:
        self._ttl = ttl if ttl > timedelta(0) else _DEFAULT_TTL
        self._scheme = scheme or "https"
        self._now = now
        # Built ONCE per resolver, never per resolve: guarded_client constructs a
        # connection pool, so a per-resolve default would trade an unguarded dial for a
        # leaked pool.
        self._http = http if http is not None else guarded_client(verify=verify)
        self._allow = allow
        self._cache_lock = threading.Lock()
        self._cache: dict[str, tuple[str, datetime]] = {}
        self._flight_lock = threading.Lock()
        self._flights: dict[str, threading.Lock] = {}

    def resolve_endpoint(self, host: str) -> str:
        """Return the endpoint ``host`` advertises in its well-known manifest.

        Five exits, and a caller classifying retryability needs all five. Four are
        verdicts and FINAL: ``ValueError`` when ``host`` is not a bare host, raised
        before anything is fetched; ``ManifestVersionRefusedError`` when the manifest
        carries a ``ver`` this reader does not accept, or none at all;
        ``NoEndpointError`` when the manifest is reachable but advertises nothing;
        ``EndpointRefusedError`` when it advertises an endpoint the rule will not
        hand back. The fifth, ``DirectoryUnavailableError``, is a failed read —
        unreachable, undecodable, or answered 404 (its subclass
        ``DocumentNotFoundError``, which still says only what the host answered) —
        and is the only one worth retrying.
        """
        # Checked BEFORE the allow overlay and before the cache. The fetch URL is
        # built by concatenation, so a value carrying a path or a query would
        # choose WHAT gets fetched rather than merely where from — and the raw
        # string is the cache key, so admitting one would also put it in a shared
        # map.
        #
        # A fault in the CALLER's value, not a verdict on the Exchange's answer, so
        # it is the same ValueError is_bare_host itself raises for a reference it
        # cannot read at all — the oracle uses one sentinel across both branches
        # here for the same reason. EndpointRefusedError stays what it says: the
        # manifest was read and its answer is unusable.
        #
        # Built by the shared constructor rather than by hand. A value that PARSES
        # and carries a credential — user:pass@exchange.example — reaches this
        # branch rather than the raising one, so a message written out here is the
        # one path into these refusals that would name the credential.
        if not is_bare_host(host):
            raise _invalid_host(host, "not a bare host")
        # The deprecated ``scheme`` argument accepts https, in any letter case, or nothing
        # (removed in 2.0); any other value refuses every resolution, undialled, with the
        # allow list's own verdict, which the client reports as not sent rather than
        # retrying.
        refuse_scheme_option(self._scheme, "resolve endpoint", NoEndpointError)
        if self._allow is not None and not self._allow(host):
            raise NoEndpointError(f"host {host} not allowed")
        cached = self._cached(host)
        if cached is not None:
            return cached
        with self._host_flight(host):
            cached = self._cached(host)
            if cached is not None:
                return cached  # another thread fetched while we waited
            return self._fetch_endpoint(host)

    def _fetch_endpoint(self, host: str) -> str:
        # The manifest is read where every reader of it reads it, leniently: an
        # unknown member is a newer minor version, not a reason to stop routing.
        _fetched, _text, doc = fetch_manifest(self._http, manifest_url(host))
        # The document version gate runs before the endpoint is so much as looked
        # at, and never caches: the next resolve fetches again.
        refusal = manifest_version_refusal(doc.get("ver") if isinstance(doc, dict) else None)
        if refusal is not None:
            raise ManifestVersionRefusedError(refusal)
        endpoint = doc.get("endpoint") if isinstance(doc, dict) else None
        if not isinstance(endpoint, str) or endpoint == "":
            raise NoEndpointError(f"host={host}")
        # Vetted BEFORE it is cached, so a refused endpoint is not held for the TTL
        # and then served to every later caller out of memory.
        refusal = endpoint_refusal(host, endpoint)
        if refusal is not None:
            raise EndpointRefusedError(refusal)
        self._store(host, endpoint)
        return endpoint

    def _cached(self, host: str) -> str | None:
        with self._cache_lock:
            entry = self._cache.get(host)
            if entry is None or self._now() > entry[1]:
                return None
            return entry[0]

    def _store(self, host: str, endpoint: str) -> None:
        with self._cache_lock:
            self._cache[host] = (endpoint, self._now() + self._ttl)

    def _host_flight(self, host: str) -> threading.Lock:
        with self._flight_lock:
            flight = self._flights.get(host)
            if flight is None:
                flight = threading.Lock()
                self._flights[host] = flight
            return flight
