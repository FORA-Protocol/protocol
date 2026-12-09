"""The well-known documents the resolver suites read, and the ``Origin`` peer that serves them."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from wire.models import WBAFile

from fora_sdk import refusal_reason
from fora_sdk.resolvers import (
    WBA_DIRECTORY_MEDIA_TYPE,
    WBA_DIRECTORY_PATH,
    CachedOfferKeyResolver,
    WBAKeyResolver,
    WBAKeyResolverOptions,
    guarded_client,
)
from fora_sdk.wire import WellKnownManifestVersion, WellKnownPath

from .answers import Answer
from .clocks import ANCHOR, HOUR
from .corpus import ACCEPTED, outcome_of
from .keys import sign_listed_directory
from .peers import Handler, Peer

if TYPE_CHECKING:
    from collections.abc import Callable, Generator

    from .answers import Request
    from .clocks import Clock
    from .keys import KeyPair

# Well-known paths the origin serves beside the SDK's WBA_DIRECTORY_PATH and
# WellKnownPath. The JWKS key doc sits apart from the endpoint manifest so the key
# face (fixed URL) and endpoint face (host-keyed fora.json) never collide.
REVOCATION_PATH = "/.well-known/fora-key-revocations.json"
JWKS_PATH = "/keys.json"
LICENSE_PATH = "/licensing/terms.txt"

#: Pass as ``content_type`` to send the document with no Content-Type.
NO_CONTENT_TYPE = ""


def ed25519_verifies(public: bytes, signature: bytes, message: bytes) -> bool:
    """Whether ``signature`` is the Ed25519 signature of ``message`` under the raw public
    key ``public``."""
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def rfc3339(instant: datetime) -> str:
    """RFC3339-Z rendering of an aware instant."""
    return instant.astimezone(UTC).isoformat().replace("+00:00", "Z")


def ed25519_jwk(x: str) -> dict[str, Any]:
    """The public JWK of the Ed25519 key whose raw public key is ``x``."""
    return {"kty": "OKP", "crv": "Ed25519", "x": x}


def wba_jwk(x: str, not_before: datetime, not_after: datetime) -> dict[str, Any]:
    """One JWK member of a WBA directory, snake_case exactly as the Go oracle
    emits it via protojson (UseProtoNames)."""
    return {
        **ed25519_jwk(x),
        "use": "sig",
        "alg": "EdDSA",
        "not_before": rfc3339(not_before),
        "not_after": rfc3339(not_after),
    }


def wba_directory(keys: list[dict[str, Any]], revocation_url: str | None = None) -> dict[str, Any]:
    """A WBAFile carrying ``keys`` (and optionally a ``revocation_url``), as a parsed value."""
    doc: dict[str, Any] = {"keys": keys}
    if revocation_url is not None:
        doc["revocation_url"] = revocation_url
    return doc


def wba_file(keys: list[dict[str, Any]]) -> WBAFile:
    """A WBAFile carrying ``keys``, as the model a resolver's selector reads."""
    return WBAFile.model_validate(wba_directory(keys))


def wba_resolver(http: Any, clock: Clock, **options: Any) -> WBAKeyResolver:
    """A key resolver that reads through ``http`` and reads its time off ``clock``, with
    ``options`` (``ttl``, ...) over those."""
    return WBAKeyResolver(WBAKeyResolverOptions(http=http, now=clock.now, **options))


def revocations(as_of: datetime, revoked: list[str]) -> dict[str, Any]:
    """A KeyRevocationList snapshot (``as_of`` RFC3339-Z and thumbprints), as a parsed value."""
    return {"as_of": rfc3339(as_of), "revoked": revoked}


def jwks_entry(kid: str, x: str) -> dict[str, Any]:
    """A valid Ed25519 JWKS entry keyed by kid (the ad-hoc doc shape)."""
    return {"kid": kid, **ed25519_jwk(x)}


def jwks(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """The ad-hoc kid-carrying JWKS key doc, ``{keys:[{kid,kty,crv,x}]}``, as a parsed value."""
    return {"keys": entries}


def manifest(
    endpoint: str | None = None, *, ver: str | None = WellKnownManifestVersion, **extra: Any
) -> dict[str, Any]:
    """A WellKnownManifest projection ({ver, role, endpoint}) with ``extra`` members over
    it, as a parsed value; omit endpoint to model a valid-but-inert manifest, and pass
    ``ver=None`` to omit the version member and model a manifest with no version at all."""
    doc: dict[str, Any] = {"role": "ROLE_EXCHANGE"}
    if ver is not None:
        doc["ver"] = ver
    if endpoint is not None:
        doc["endpoint"] = endpoint
    doc.update(extra)
    return doc


#: A license digest no document has: a read that must refuse before any bytes are compared.
UNMATCHED_DIGEST = "sha256:" + "0" * 64


# Convenience validity-window builders around the shared anchor.
def active_jwk(x: str) -> dict[str, Any]:
    return wba_jwk(x, ANCHOR - HOUR, ANCHOR + HOUR)


def expired_jwk(x: str) -> dict[str, Any]:
    return wba_jwk(x, ANCHOR - 2 * HOUR, ANCHOR - HOUR)


def long_jwk(x: str) -> dict[str, Any]:
    return wba_jwk(x, ANCHOR - HOUR, ANCHOR + 1000 * HOUR)


def caused_by(exc: BaseException | None, kind: type[BaseException]) -> BaseException | None:
    """The first exception of type ``kind`` in ``exc``'s chain, ``exc`` included, or
    ``None``. The chain follows ``__cause__``, else ``__context__``, and stops at a link
    it has seen, so a cycle ends it."""
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        if isinstance(exc, kind):
            return exc
        seen.add(id(exc))
        exc = exc.__cause__ or exc.__context__
    return None


def signed_directory(
    document: dict[str, Any],
    *,
    content_type: str = WBA_DIRECTORY_MEDIA_TYPE,
    window: tuple[int, int] | None = None,
) -> Handler:
    """A route that serves ``document`` as a key directory signed, for the authority it
    was fetched from, by every listed key a test made through ``keys``. ``content_type``
    ``NO_CONTENT_TYPE`` sends no Content-Type, and ``window`` is ``(created, expires)`` in
    unix seconds, by default one wide enough for every test clock."""
    body = Answer.json(document).body

    def serve(request: Request) -> Answer:
        authority = (request.header("host") or "").lower()
        headers = dict(sign_listed_directory(authority, body, window))
        if content_type != NO_CONTENT_TYPE:
            headers = {"content-type": content_type, **headers}
        return Answer.bytes(body, headers=headers)

    return serve


class Origin(Peer):
    """A peer that serves the WBA directory, revocation snapshot, JWKS key doc and fora.json
    manifest, each independently settable so a test can rotate keys, publish a new
    revocation snapshot, or force a 500. Each setter takes a document value, or an
    :class:`Answer` to serve one that is malformed or answered some other way."""

    def directory(
        self,
        document: dict[str, Any] | Answer,
        *,
        content_type: str = WBA_DIRECTORY_MEDIA_TYPE,
        window: tuple[int, int] | None = None,
    ) -> None:
        """Serve ``document`` as the signed WBA key directory; ``content_type`` and
        ``window`` are as for :func:`signed_directory`."""
        if isinstance(document, Answer):
            self.route(WBA_DIRECTORY_PATH, document)
        else:
            self.route(
                WBA_DIRECTORY_PATH,
                signed_directory(document, content_type=content_type, window=window),
            )

    def revocations(self, document: dict[str, Any] | Answer) -> None:
        """Serve ``document`` as the revocation snapshot."""
        self.route(REVOCATION_PATH, _answer_of(document))

    def jwks(self, document: dict[str, Any] | Answer) -> None:
        """Serve ``document`` as the ad-hoc JWKS key doc."""
        self.route(JWKS_PATH, _answer_of(document))

    def manifest(self, document: dict[str, Any] | Answer) -> None:
        """Serve ``document`` as the fora.json manifest."""
        self.route(WellKnownPath, _answer_of(document))

    def license(self, body: bytes) -> None:
        """Serve ``body`` as the license text."""
        self.route(LICENSE_PATH, Answer.bytes(body))

    def revocation_url(self) -> str:
        """The URL of the revocation snapshot."""
        return self.url_for(REVOCATION_PATH)

    def license_url(self) -> str:
        """The URL of the license text."""
        return self.url_for(LICENSE_PATH)


class PlainOrigin(Origin):
    """An :class:`Origin` that answers plain http: the directory a resolver that always
    fetches over https must not reach."""

    tls = False


class PooledOrigin(Origin):
    """An :class:`Origin` that keeps each connection open for the next request, so a client
    that pools its connections shows as fewer connections than requests."""

    keep_alive = True


def _answer_of(document: dict[str, Any] | Answer) -> Answer:
    return document if isinstance(document, Answer) else Answer.json(document)


def face_outcome(
    face: str, origin: Origin, clock: Clock, key: KeyPair
) -> tuple[str, BaseException | None]:
    """The corpus outcome of resolving ``key``, which ``origin``'s directory lists, through
    the resolver ``face`` a directory-reading row names, ``wba_key_resolver`` or
    ``offer_key_resolver``, with the failure it raised, if any, for the assertion message
    (:func:`face_resolver`, :func:`face_verdict`)."""
    with face_resolver(face, origin, clock, key) as resolve:
        return face_verdict(face, key, resolve)


@contextmanager
def face_resolver(
    face: str, origin: Origin, clock: Clock, key: KeyPair
) -> Generator[Callable[[], bytes | None]]:
    """A resolve of ``key``, which ``origin``'s directory lists, through one resolver of
    ``face``, so a test can resolve again with the same resolver after moving ``clock``.

    Each resolver reads through the client the SDK builds, trusting the run's test CA, and
    reads its time off ``clock``: ``CachedOfferKeyResolver`` takes the CA as ``verify=``,
    and ``WBAKeyResolver``, which takes no ``verify``, reads through
    ``guarded_client(verify=...)``, the SDK's own guarded client, which is closed when the
    block ends. A face the corpus does not name fails the test."""
    if face == "wba_key_resolver":
        with guarded_client(verify=origin.trust) as http:
            wba = wba_resolver(http, clock)
            yield lambda: wba.resolve(key.thumbprint, origin.url)
    elif face == "offer_key_resolver":
        offer = CachedOfferKeyResolver(verify=origin.trust, now=clock.now)
        yield lambda: offer.resolve(origin.host)
    else:
        pytest.fail(f"face {face!r} is neither resolver")


def face_verdict(
    face: str, key: KeyPair, resolve: Callable[[], bytes | None]
) -> tuple[str, BaseException | None]:
    """The corpus outcome of one ``resolve``, with the failure it raised, if any. A key
    handed out must be ``key``. Any failure is a refusal, read by the token it carries; one
    with no token renders as ``refused:``, which matches no row."""
    try:
        got = resolve()
    except Exception as raised:  # the refusal is classified, not handled
        return outcome_of(False, refusal_reason(raised)), raised
    if got != key.public:
        pytest.fail(f"{face}: the resolver handed out {got!r}, not the listed key")
    return ACCEPTED, None
