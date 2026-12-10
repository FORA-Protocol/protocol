"""Reading the documents the protocol defines, as a party publishes them.

Four documents are served over plain HTTPS rather than answered over RPC: the
well-known manifest (``/.well-known/fora.json``), the WBA key directory
(``/.well-known/http-message-signatures-directory``), the key revocation list a
directory points to, and the license document a ``License.uri`` names. This module is
the one place each of them is fetched and decoded.

Two faces read them, and they share everything up to the decision of how strict to be.

- **The public readers** (:func:`read_manifest`, :func:`read_wba_directory`,
  :func:`read_revocation_list`, :func:`read_license_document`) check what a party
  publishes. Each refuses a document served under the wrong media type, a body that
  fails the published strict JSON Schema of its message or one of the cross-field
  rules, and, for a license document, bytes that do not hash to ``uri_digest``. Each
  returns the parsed generated model, or raises; none returns ``None``. A conformance
  harness reads through these.
- **The resolvers** (the endpoint resolver, the registration-requirements reader, the
  WBA key resolver and the offer-directory fetch) read the same documents to route and
  to verify. They call the lenient functions below, which skip the strict check: a
  reader that must accept a newer protocol version cannot refuse a field it does not
  know.

A key directory is read under the Web Bot Auth profile by both faces: it is fetched
with no redirect and must be served as
``application/http-message-signatures-directory+json``. Its response signature, present
or not, is not read: every key it lists is used. A revocation list and the manifest may
follow up to five redirects here, though profile 1.1 reads both with no redirect, as the
Go SDK does; this SDK's expected failures of the document-fetch corpus record the
difference.

Every fetch goes through the SDK's guarded client by default, the same one the
resolvers use for an address another party chose: the dial-time SSRF guard refuses
loopback, private and metadata addresses, and the scheme guard refuses anything but
https. Nothing relaxes them. A client passed as ``http=`` is used as given, and only its
address check and TLS trust are then the caller's (AGENTS.md, "SDK code"): every read
requires https on the first URL and on every redirect hop, follows at most five hops and
none that carries credentials, and caps the body at 1 MiB, refused and never truncated
past it, whatever client sends it.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import warnings
from contextlib import nullcontext
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Generic, TypeVar

from pydantic import BaseModel, ValidationError
from wire.models import KeyRevocationList, License, WBAFile, WellKnownManifest

from fora_sdk._hostref import _invalid_host
from fora_sdk._wirevalue import as_obj
from fora_sdk.hosts import is_bare_domain
from fora_sdk.refusal import RefusalError
from fora_sdk.resolvers._directory_keys import decode_jwk
from fora_sdk.resolvers._fetch import Fetched, fetch_document
from fora_sdk.resolvers._http import guarded_client
from fora_sdk.resolvers._urls import (
    WBA_DIRECTORY_PATH,
    manifest_url,
    wba_directory_target,
    wba_directory_url,
)
from fora_sdk.resolvers.errors import (
    DigestMismatchError,
    DirectoryUnavailableError,
    ManifestVersionRefusedError,
    MediaTypeRefusedError,
)
from fora_sdk.strict import StrictViolationError, check_strict
from fora_sdk.wire import manifest_version_refusal

if TYPE_CHECKING:
    import ssl

    import httpx

__all__ = [
    "MANIFEST_MEDIA_TYPE",
    "WBA_DIRECTORY_MEDIA_TYPE",
    "WBA_DIRECTORY_PATH",
    "Document",
    "LicenseDocument",
    "read_license_document",
    "read_manifest",
    "read_revocation_list",
    "read_wba_directory",
    "wba_directory_url",
]

#: The media type ``/.well-known/fora.json`` is served under.
MANIFEST_MEDIA_TYPE = "application/json"
#: The media type a Web Bot Auth key directory is served under (WG-00 §5.5). Any other
#: label, the JWK Set type ``application/jwk-set+json`` included, is refused.
WBA_DIRECTORY_MEDIA_TYPE = "application/http-message-signatures-directory+json"


_MANIFEST = "fora.v1.WellKnownManifest"
_WBA_FILE = "fora.v1.WBAFile"
_REVOCATION_LIST = "fora.v1.KeyRevocationList"
_LICENSE = "fora.v1.License"

#: The digest methods ``License.uri_digest`` admits, and the hash each one names.
_DIGEST_METHODS = frozenset({"sha256", "sha384", "sha512"})

M = TypeVar("M", bound=BaseModel)


@dataclass(frozen=True)
class Document(Generic[M]):
    """One document a reader fetched and accepted."""

    #: The parsed generated model.
    message: M
    #: The ``Content-Type`` essence the document was served under, lowercased and
    #: without parameters. For the manifest and the WBA directory it is the media type
    #: the protocol names, since anything else is refused; for a revocation list,
    #: which the protocol names none for, it is whatever was served, or ``None``.
    media_type: str | None
    #: The URL that was fetched.
    url: str
    #: The bytes as served.
    body: bytes


@dataclass(frozen=True)
class LicenseDocument:
    """The document a ``License.uri`` names, verified against ``License.uri_digest``."""

    #: The bytes as served.
    body: bytes
    #: The digest of ``body`` in ``method:hexdigest`` form. Equal to the license's
    #: ``uri_digest``, since anything else is refused.
    digest: str
    #: The ``Content-Type`` essence the document was served under, or ``None``. The
    #: protocol names no media type for a license document, so it is not checked.
    media_type: str | None
    #: The URL that was fetched.
    url: str


# --- the shared reads: one fetch-and-decode per document ------------------------------


def decode_manifest(fetched: Fetched) -> tuple[str, Any]:
    """The manifest's text and its decoded JSON value.

    Decoded as UTF-8 exactly once, because the registration-requirements reader slices
    a member out of this text to compile it from the bytes as served. Invalid UTF-8 and
    a body that is not JSON both read as an undecodable manifest, a transport failure.
    No member is read here: each caller applies the version gate first, under its own
    verdict.
    """
    try:
        text = fetched.body.decode("utf-8")
        return text, json.loads(text)
    except ValueError as exc:
        raise DirectoryUnavailableError(f"manifest decode {fetched.url}") from exc


def _document_version_refusal(doc: Any) -> RefusalError | None:
    """The version gate's verdict on a decoded document, or None when it passes. A document
    that is not an object carries no ``ver``, so it is refused as an absent one."""
    members = as_obj(doc)
    return manifest_version_refusal(members.get("ver") if members is not None else None)


def fetch_manifest(http: httpx.Client, url: str) -> tuple[Fetched, str, Any]:
    """GET a manifest and decode it, leniently: no media type, no strict check."""
    fetched = fetch_document(http, url)
    text, doc = decode_manifest(fetched)
    return fetched, text, doc


def fetch_wba_directory(http: httpx.Client, url: str) -> WBAFile:
    """GET ``url`` with no redirect and decode the body as a key set (:func:`_wba_file`).

    The media type must be :data:`WBA_DIRECTORY_MEDIA_TYPE`, and the file returned lists
    every key the directory lists that the one JWK decoder accepts: a response signature,
    present or not, is not read.

    The resolvers' read of a directory: :meth:`WBAKeyResolver._fetch_directory` on the
    signature-verification path and
    :class:`~fora_sdk.resolvers.CachedOfferKeyResolver` on the offer-key path. Go shares a
    single ``fetchWBAFile`` between the same two call sites for the same reason, so the two
    paths cannot drift apart.

    Every failure leaves as :class:`DirectoryUnavailableError`, which is what lets each
    caller make its own raise-or-contain choice against ONE exception type.
    ``fetch_document`` folds in every transport failure, every non-200, and every way the
    URL itself can be refused — a malformed A-label and an over-long label included —
    and raises two subclasses that say which: :class:`DocumentNotFoundError` for a 404
    and :class:`RedirectRefusedError` for any 3xx. This adds the arms it does not cover:
    a wrong media type and a body that is not a key set.
    """
    fetched = fetch_document(http, url, follow_redirects=False)
    if fetched.media_type != WBA_DIRECTORY_MEDIA_TYPE:
        raise DirectoryUnavailableError(
            f"{url} was served as {fetched.media_type!r}, not {WBA_DIRECTORY_MEDIA_TYPE!r}"
        )
    return _wba_file(fetched)


def _wba_file(fetched: Fetched) -> WBAFile:
    """A WBA directory decoded as a key set: its members other than ``keys`` as the
    ``WBAFile`` decodes them, leniently (an unknown member is a newer minor version), and
    each key on its own through the one JWK decoder (:func:`decode_jwk`). A key that does
    not decode, such as one whose ``x`` is not a string, or that the decoder refuses is
    left out, and the directory's other keys still count. A body that is not a JSON
    object, a ``keys`` member that is not an array, or another member that does not decode
    is not a key set: :class:`DirectoryUnavailableError` caused by the
    ``document_unavailable`` refusal, so none of its keys counts."""
    detail = f"{_WBA_FILE} decode {fetched.url}"
    try:
        members = json.loads(fetched.body)
    except ValueError:
        members = None
    keys = members.pop("keys", None) if isinstance(members, dict) else None
    if not isinstance(members, dict) or not isinstance(keys, list | None):
        raise DirectoryUnavailableError(detail) from RefusalError("document_unavailable", detail)
    try:
        file = WBAFile.model_validate(members)
    except ValidationError as exc:
        raise DirectoryUnavailableError(detail) from RefusalError("document_unavailable", str(exc))
    decoded = [decode_jwk(entry) for entry in keys or []]
    return file.model_copy(update={"keys": [d[0] for d in decoded if d is not None]})


def fetch_revocation_list(http: httpx.Client, url: str) -> KeyRevocationList:
    """GET ``url`` and decode the body as a :class:`KeyRevocationList`, leniently.

    Raises :class:`DirectoryUnavailableError` on any failure; the WBA resolver's
    revocation refresh contains it and keeps the snapshot it holds.
    """
    return _parse(fetch_document(http, url), _REVOCATION_LIST, KeyRevocationList)


# --- the checks a public reader applies ----------------------------------------------


@dataclass(frozen=True)
class _Kind(Generic[M]):
    """What the contract says about one document: its message, and the media type it is
    served under when the protocol names one."""

    message_name: str
    model: type[M]
    media_type: str | None
    #: Whether ``ver`` is read before any other member (the manifest's rule).
    version_gate: bool = False


MANIFEST = _Kind(_MANIFEST, WellKnownManifest, MANIFEST_MEDIA_TYPE, version_gate=True)
WBA_DIRECTORY = _Kind(_WBA_FILE, WBAFile, WBA_DIRECTORY_MEDIA_TYPE)
REVOCATION_LIST = _Kind(_REVOCATION_LIST, KeyRevocationList, None)


def accept(kind: _Kind[M], fetched: Fetched) -> Document[M]:
    """Check a fetched document as ``kind`` and parse it, or raise.

    Checks the media type the protocol names, if any, the body as JSON, the manifest's
    ``ver``, and the strict schema and cross-field rules. The body is read only when
    served as this document, and the manifest's other members only under a recognised
    ``ver``, which decides what they mean. Pure: the document-check corpus replays it
    with the bytes and the label it carries, so the languages answer alike.
    """
    if kind.media_type is not None and fetched.media_type != kind.media_type:
        served = "no media type" if fetched.media_type is None else repr(fetched.media_type)
        raise MediaTypeRefusedError(
            f"{fetched.url} was served with {served}, not {kind.media_type!r}"
        )
    try:
        payload = json.loads(fetched.body.decode("utf-8"))
    except ValueError:
        detail = f"decode {fetched.url}"
        raise DirectoryUnavailableError(detail) from RefusalError("document_unavailable", detail)
    if kind.version_gate:
        refusal = _document_version_refusal(payload)
        if refusal is not None:
            raise ManifestVersionRefusedError(str(refusal)) from refusal
    check_strict(kind.message_name, payload)
    try:
        message = kind.model.model_validate_json(fetched.body)
    except ValidationError as exc:
        # A value the schema leaves to the parse, such as a timestamp that is not
        # RFC 3339, is the document breaking its message all the same. The model also
        # names an enum by its value name, so an enum written as its number, which the
        # schema admits and the Go reader accepts, is refused here.
        raise StrictViolationError(kind.message_name, f": {_first_error(exc)}") from exc
    return Document(
        message=message, media_type=fetched.media_type, url=fetched.url, body=fetched.body
    )


def verify_digest(uri_digest: str, fetched: Fetched) -> LicenseDocument:
    """Hash the fetched bytes with ``uri_digest``'s method and compare, or raise.

    Pure, and replayed by the license-digest corpus. ``uri_digest`` has passed the
    strict ``License`` check by the time a reader calls this, so its method is one of
    the three the contract admits; a value that is not raises ``ValueError``.
    """
    method, _, expected = uri_digest.partition(":")
    if method not in _DIGEST_METHODS:
        raise ValueError(f"uri_digest names no supported method: {method!r}")
    actual = hashlib.new(method, fetched.body).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise DigestMismatchError(
            f"document at {fetched.url} hashes to {method}:{actual}, the license pins {uri_digest}"
        )
    return LicenseDocument(
        body=fetched.body,
        digest=f"{method}:{actual}",
        media_type=fetched.media_type,
        url=fetched.url,
    )


# --- the public readers ---------------------------------------------------------------


def read_manifest(
    domain: str,
    *,
    http: httpx.Client | None = None,
    verify: ssl.SSLContext | None = None,
) -> Document[WellKnownManifest]:
    """Fetch and check ``domain``'s ``/.well-known/fora.json``.

    The media type must be ``application/json``, the body JSON, ``ver`` a recognised
    major version, and the document must pass the strict ``WellKnownManifest`` schema
    and cross-field rules. The body is read only when served as this document, and other
    members only under a recognised ``ver``, which decides what they mean.

    Raises ``ValueError`` when ``domain`` is not a host as the wire carries one
    (:func:`~fora_sdk.hosts.is_bare_domain`; a port is allowed), before anything is
    dialled, a refusal for ``invalid_host``; :class:`DirectoryUnavailableError` when the
    fetch fails or the body is not JSON (its subclass :class:`DocumentNotFoundError` for a
    404);
    :class:`MediaTypeRefusedError`; :class:`ManifestVersionRefusedError`; and
    :class:`~fora_sdk.strict.StrictViolationError`.

    ``http`` defaults to :func:`~fora_sdk.resolvers.guarded_client`, built for this call
    with ``verify`` and closed after it. A client passed in is used as given and left open:
    its address check and TLS trust are the caller's responsibility (AGENTS.md, "SDK
    code"), and the read still requires https on the first URL and every redirect hop, and
    follows at most five.
    """
    if not is_bare_domain(domain):
        raise _invalid_host(domain, "not a bare domain")
    fetched = _fetch(manifest_url(domain), http, verify)
    return accept(MANIFEST, fetched)


def read_wba_directory(
    url_or_domain: str,
    *,
    http: httpx.Client | None = None,
    now: int | None = None,
    verify: ssl.SSLContext | None = None,
) -> Document[WBAFile]:
    """Fetch and check a WBA key directory.

    ``url_or_domain`` is either the directory's full URL or a bare host, in which case
    the directory is read from
    ``https://host/.well-known/http-message-signatures-directory``. The directory is
    fetched with no redirect: a redirect fails the fetch. The media type must be
    ``application/http-message-signatures-directory+json``, the body must pass the
    strict ``WBAFile`` schema and the cross-field rules. A response signature, present
    or not, is not read. Key validity windows and revocation are not evaluated: that is
    the WBA key resolver's job, and a directory listing an expired key is still a
    well-formed directory.

    ``now`` is deprecated: no reader reads it, because a key directory's response
    signature is not checked. Passing it warns with ``DeprecationWarning``.

    Raises ``ValueError`` for a value that is neither a URL nor a bare host;
    :class:`DirectoryUnavailableError` (its subclasses :class:`DocumentNotFoundError`
    for a 404 and :class:`RedirectRefusedError` for any 3xx);
    :class:`MediaTypeRefusedError`; and :class:`~fora_sdk.strict.StrictViolationError`.
    ``http`` and ``verify`` are as for :func:`read_manifest`. A full URL that is
    not https raises :class:`DirectoryUnavailableError` caused by the ``scheme_refused``
    refusal, before anything is dialled.
    """
    if now is not None:
        warnings.warn(
            "read_wba_directory(now=...) is ignored: a key directory's response signature "
            "is not checked",
            DeprecationWarning,
            stacklevel=2,
        )
    url = wba_directory_target(url_or_domain)
    fetched = _fetch(url, http, verify, redirects=False)
    return accept(WBA_DIRECTORY, fetched)


def read_revocation_list(
    url: str, *, http: httpx.Client | None = None, verify: ssl.SSLContext | None = None
) -> Document[KeyRevocationList]:
    """Fetch and check the key revocation list at ``url``, a directory's ``revocation_url``.

    The protocol names no media type for this document, so the label is reported and
    not checked. The body must pass the strict ``KeyRevocationList`` schema and the
    cross-field rules. Whether ``url`` is anchored to the directory's host is the
    caller's question: the WBA key resolver skips a list that is not.

    Raises :class:`DirectoryUnavailableError` (its subclass
    :class:`DocumentNotFoundError` for a 404) and
    :class:`~fora_sdk.strict.StrictViolationError`. ``http`` and ``verify`` are as for
    :func:`read_manifest`.
    """
    fetched = _fetch(url, http, verify)
    return accept(REVOCATION_LIST, fetched)


def read_license_document(
    license_: License,
    *,
    http: httpx.Client | None = None,
    verify: ssl.SSLContext | None = None,
) -> LicenseDocument:
    """Fetch the document ``license_.uri`` names and verify it against ``uri_digest``.

    The license itself is checked first, against the strict ``License`` schema and its
    cross-field rules, so a ``uri`` without a digest, or a digest whose method is not
    sha256, sha384 or sha512, is refused before anything is dialled. The fetched bytes
    are then hashed with the digest's method and compared with it. The protocol names no
    media type for a license document, so the label is reported and not checked.

    A ``uri`` with a scheme other than https, such as a data-labels identifier that is
    not a URL, is refused (``scheme_refused``) and reported as
    :class:`DirectoryUnavailableError`: it names a document, not a place to fetch one.

    Raises ``ValueError`` when the license carries no ``uri``;
    :class:`~fora_sdk.strict.StrictViolationError`; :class:`DirectoryUnavailableError`
    (its subclass :class:`DocumentNotFoundError` for a 404); and
    :class:`DigestMismatchError`. ``http`` and ``verify`` are as for :func:`read_manifest`.
    """
    if not license_.uri:
        raise ValueError("license carries no uri: there is no document to read")
    check_strict(_LICENSE, license_.model_dump(mode="json", exclude_none=True))
    fetched = _fetch(license_.uri, http, verify)
    return verify_digest(license_.uri_digest or "", fetched)


# --- helpers --------------------------------------------------------------------------


def _fetch(
    url: str, http: httpx.Client | None, verify: ssl.SSLContext | None, *, redirects: bool = True
) -> Fetched:
    """GET ``url`` through the caller's client, left open, or through a guarded one that
    trusts ``verify`` and is closed after the read."""
    with nullcontext(http) if http is not None else guarded_client(verify=verify) as client:
        return fetch_document(client, url, follow_redirects=redirects)


def _first_error(exc: ValidationError) -> str:
    first = exc.errors()[0]
    where = "/" + "/".join(str(p) for p in first["loc"])
    return f"at {where}: {first['msg']}"


def _parse(fetched: Fetched, name: str, model: type[M]) -> M:
    try:
        return model.model_validate_json(fetched.body)
    except ValidationError as exc:
        raise DirectoryUnavailableError(f"{name} decode {fetched.url}") from exc
