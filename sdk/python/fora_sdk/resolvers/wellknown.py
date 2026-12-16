"""The two well-known fetching faces.

``WellKnownKeyResolver`` reads one fixed JWKS URL, keyed by kid; the JWKS doc is
the kid-carrying ``{"keys":[{"kid","kty":"OKP","crv":"Ed25519","x"}]}`` shape, a JWK
Set with no generated wrapper message. Each key is decided on its own: it is decoded as
a ``JsonWebKey`` through the one JWK decoder the directory readers share
(``decode_jwk``), and a key that does not decode, that the decoder refuses,
or that has no kid is skipped while the set's other keys still resolve. A body that is not
a key set (``split_key_set``) is refused as ``document_unavailable`` and nothing is cached,
as the Go oracle's read refuses it.

``WellKnownEndpointResolver`` is host-keyed: it fetches
``https://{host}/.well-known/fora.json``, refuses the document unless its
``ver`` carries a recognised major (``ManifestVersionRefusedError``), then reads
the ``endpoint`` field (ignoring unknown fields). The version gate is this
face's alone — the key face reads a JWKS document that carries no manifest
version. Both port the Go oracle's lazy-fetch + TTL cache +
single-flight coalescing and its fail-closed taxonomy.

Each face's default client follows its URL's provenance, as the Go oracle's
``WellKnownOptions.HTTP`` does. The key face's URL is fixed and operator-chosen, so it
defaults to :func:`~fora_sdk.resolvers._http.configured_origin_client`: that URL's host and
port are dialled with no address guard, over https alone, and a redirect to any other host
or port is dialled through the guard. The endpoint face's host is an ``Offer.exchange``
domain another party chose, so it defaults to the SSRF-guarded
:func:`~fora_sdk.resolvers._http.guarded_client`. An ``http=`` client replaces either
default; its address check and TLS trust are then the caller's responsibility (AGENTS.md,
"SDK code"), and every read still requires https and caps the redirects. ``verify=``
replaces the TLS roots a default client trusts (certifi's), and is not applied to a
client passed as ``http=``.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from fora_sdk._endpoint_rule import endpoint_refusal
from fora_sdk._hostref import _invalid_host
from fora_sdk.hosts import is_bare_domain
from fora_sdk.resolvers._directory_keys import decode_jwk, split_key_set
from fora_sdk.resolvers._fetch import fetch_strict
from fora_sdk.resolvers._http import configured_origin_client, guarded_client
from fora_sdk.resolvers._urls import manifest_url
from fora_sdk.resolvers.documents import _document_version_refusal, fetch_manifest
from fora_sdk.resolvers.errors import (
    EndpointRefusedError,
    ManifestVersionRefusedError,
    NoEndpointError,
)

if TYPE_CHECKING:
    import ssl

    import httpx

_DEFAULT_TTL = timedelta(minutes=5)

NowFn = Callable[[], datetime]
AllowFn = Callable[[str], bool]


def _now_utc() -> datetime:
    return datetime.now(UTC)


def ed25519_keys_from_jwks(doc: object) -> dict[str, bytes]:
    """Extract the Ed25519 public keys (keyed by kid) from a parsed JWKS doc, each key
    decided on its own (see the module docstring). A ``doc`` with no ``keys`` array holds
    no key here; the resolver's own read refuses such a body (:func:`split_key_set`)."""
    keys = doc.get("keys") if isinstance(doc, dict) else None
    return _keys_by_kid(keys if isinstance(keys, list) else [])


def _keys_by_kid(keys: list[object]) -> dict[str, bytes]:
    """The Ed25519 public keys of a JWK Set's keys, keyed by kid, each decided on its own
    through the one JWK decoder."""
    out: dict[str, bytes] = {}
    for entry in keys:
        decoded = decode_jwk(entry)
        if decoded is not None and decoded[0].kid:
            out[decoded[0].kid] = decoded[1]
    return out


class WellKnownKeyResolver:
    """Lazily fetch the JWKS at ``url`` and cache resolved keys with a TTL.

    ``http`` defaults to :func:`~fora_sdk.resolvers._http.configured_origin_client`, built
    with ``verify``. A client passed as ``http`` is used as given; its address check and TLS
    trust are the caller's responsibility (AGENTS.md, "SDK code"). The read requires https
    whatever the client is: a ``url`` that is not https raises
    :class:`~fora_sdk.resolvers.DirectoryUnavailableError` caused by the ``scheme_refused``
    refusal."""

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
        self._http = http if http is not None else configured_origin_client(url, verify=verify)
        self._allow = allow
        self._lock = threading.Lock()
        self._cache: dict[str, bytes] = {}
        self._cache_exp: datetime | None = None

    def resolve(self, keyid: str, directory: str = "") -> bytes | None:
        """Return the public key for ``keyid``, or None (unknown key miss).

        ``directory`` is the key directory a verified signature names (see
        :class:`~fora_sdk.keyresolver.KeyResolver`). This resolver reads one fixed URL,
        so it answers from that whatever the directory.

        Raises DirectoryUnavailableError on a fetch/decode failure — a fail-closed
        halt DISTINCT from the None miss a composite treats as "fall through".
        """
        del directory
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
            _, keys = split_key_set(fetch_strict(self._http, self._url), self._url)
            self._cache = _keys_by_kid(keys)
            self._cache_exp = self._now() + self._ttl


class WellKnownEndpointResolver:
    """Host-keyed resolver of an Exchange domain to its self-advertised endpoint.

    ``http`` defaults to :func:`~fora_sdk.resolvers._http.guarded_client`, built once
    for this resolver with ``verify``: the host is request-derived, so the SSRF address
    guard and the https-only scheme guard apply to that default. A client passed as ``http``
    is used as given; its address check and TLS trust are the caller's responsibility
    (AGENTS.md, "SDK code"), and the read still requires https.
    """

    def __init__(
        self,
        *,
        ttl: timedelta = _DEFAULT_TTL,
        allow: AllowFn | None = None,
        now: NowFn = _now_utc,
        http: httpx.Client | None = None,
        verify: ssl.SSLContext | None = None,
    ) -> None:
        self._ttl = ttl if ttl > timedelta(0) else _DEFAULT_TTL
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
        verdicts and FINAL: ``ValueError`` when ``host`` is not a host as the wire
        carries one (:func:`~fora_sdk.hosts.is_bare_domain`; a port is allowed), raised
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
        # The rule is the wire's host rule, is_bare_domain, the one Go's ParseHost
        # applies: a trailing root dot, an underscore and a bracketed IPv6 literal are
        # hosts a URL can hold, and none of them is a host as the wire carries one.
        #
        # A fault in the CALLER's value, not a verdict on the Exchange's answer, so
        # it is the invalid_host ValueError, the one a reference that cannot be read
        # at all raises too. EndpointRefusedError stays what it says: the manifest was
        # read and its answer is unusable.
        #
        # Built by the shared constructor rather than by hand, because it redacts: a
        # value that carries a credential, user:pass@exchange.example, is refused here,
        # and a message written out here would name the credential.
        if not is_bare_domain(host):
            raise _invalid_host(host, "not a bare domain")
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
        refusal = _document_version_refusal(doc)
        if refusal is not None:
            raise ManifestVersionRefusedError(str(refusal)) from refusal
        endpoint = doc.get("endpoint") if isinstance(doc, dict) else None
        if not isinstance(endpoint, str) or endpoint == "":
            raise NoEndpointError(f"host={host}")
        # Vetted BEFORE it is cached, so a refused endpoint is not held for the TTL
        # and then served to every later caller out of memory.
        refusal = endpoint_refusal(host, endpoint)
        if refusal is not None:
            raise EndpointRefusedError(str(refusal)) from refusal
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
