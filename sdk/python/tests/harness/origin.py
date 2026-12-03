"""The well-known documents the resolver suites read, and the in-process origin that serves them."""

from __future__ import annotations

import json
import queue
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from fora_sdk.b64 import b64url_nopad
from fora_sdk.directory_signature import sign_directory_response
from fora_sdk.identity import generate_key
from fora_sdk.resolvers import WBA_DIRECTORY_MEDIA_TYPE, WBA_DIRECTORY_PATH
from fora_sdk.thumbprint import thumbprint
from fora_sdk.wire import WellKnownManifestVersion, WellKnownPath

from .loopback import serve

# Well-known paths the origin serves beside the SDK's WBA_DIRECTORY_PATH and
# WellKnownPath. The JWKS key doc sits apart from the endpoint manifest so the key
# face (fixed URL) and endpoint face (host-keyed fora.json) never collide.
REVOCATION_PATH = "/.well-known/fora-key-revocations.json"
JWKS_PATH = "/keys.json"
LICENSE_PATH = "/licensing/terms.txt"

# The shared anchor sits well inside the validity windows the active-key builders
# emit.
ANCHOR = datetime(2026, 5, 1, 12, 0, 0, tzinfo=UTC)
HOUR = timedelta(hours=1)


# A window wide enough to contain every injected test clock.
_DIRECTORY_SIGNATURE_CREATED = 1
_DIRECTORY_SIGNATURE_EXPIRES = 1 << 40

# base64url public key -> the seed that signs a directory listing it.
_DIRECTORY_KEYS: dict[str, bytes] = {}
_DIRECTORY_KEYS_LOCK = threading.Lock()


def send_directory(
    handler: BaseHTTPRequestHandler,
    body: bytes,
    *,
    content_type: str | None = WBA_DIRECTORY_MEDIA_TYPE,
    window: tuple[int, int] | None = None,
) -> None:
    """Answer ``handler``'s request with the key directory ``body``, signed for the
    authority it was fetched from by every listed key a test registered.

    ``content_type`` ``None`` sends no Content-Type. The signatures cover the wide default
    window unless ``window`` gives ``(created, expires)`` in unix seconds. A body that
    lists no registered key, or is not a directory at all, goes unsigned."""
    created, expires = window or (_DIRECTORY_SIGNATURE_CREATED, _DIRECTORY_SIGNATURE_EXPIRES)
    handler.send_response(200)
    if content_type is not None:
        handler.send_header("content-type", content_type)
    authority = (handler.headers.get("host") or "").lower()
    for name, value in _directory_signature(authority, body, created, expires).items():
        handler.send_header(name, value)
    handler.send_header("content-length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _directory_signature(authority: str, body: bytes, created: int, expires: int) -> dict[str, str]:
    try:
        listed = [k.get("x") for k in json.loads(body).get("keys") or []]
    except (ValueError, AttributeError, TypeError):
        return {}
    with _DIRECTORY_KEYS_LOCK:
        seeds = [_DIRECTORY_KEYS[x] for x in listed if isinstance(x, str) and x in _DIRECTORY_KEYS]
    if not seeds:
        return {}
    return sign_directory_response(authority, body, seeds, created, expires).headers()


@dataclass(frozen=True)
class TestKey:
    """A real Ed25519 key: raw 32-byte public key, its base64url ``x``, its RFC 7638
    thumbprint (the WBA keyid), and the seed that signs with it."""

    raw_pub: bytes
    x: str
    tp: str
    seed: bytes

    def sign(self, message: bytes) -> bytes:
        """The Ed25519 signature of ``message`` under this key."""
        return Ed25519PrivateKey.from_private_bytes(self.seed).sign(message)


def make_key(seed: bytes | None = None, *, register: bool = True) -> TestKey:
    """The Ed25519 key a 32-byte ``seed`` derives, or a fresh one from the SDK's
    ``generate_key``; it signs every served directory that lists it unless ``register``
    is false."""
    if seed is None:
        seed = generate_key()[0].private_bytes_raw()
    raw = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    key = TestKey(raw_pub=raw, x=b64url_nopad(raw), tp=thumbprint(raw), seed=seed)
    if register:
        with _DIRECTORY_KEYS_LOCK:
            _DIRECTORY_KEYS[key.x] = seed
    return key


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


def wba_file_json(keys: list[dict[str, Any]], revocation_url: str | None = None) -> str:
    """Serialize a WBAFile carrying keys (and optionally a revocation_url)."""
    doc: dict[str, Any] = {"keys": keys}
    if revocation_url is not None:
        doc["revocation_url"] = revocation_url
    return json.dumps(doc)


def revocation_json(as_of: datetime, revoked: list[str]) -> str:
    """Serialize a KeyRevocationList snapshot (as_of RFC3339-Z + thumbprints)."""
    return json.dumps({"as_of": rfc3339(as_of), "revoked": revoked})


def jwks_entry(kid: str, x: str) -> dict[str, Any]:
    """A valid Ed25519 JWKS entry keyed by kid (the ad-hoc doc shape)."""
    return {"kid": kid, **ed25519_jwk(x)}


def jwks_key_doc_json(entries: list[dict[str, Any]]) -> str:
    """Serialize the ad-hoc kid-carrying JWKS key doc: ``{keys:[{kid,kty,crv,x}]}``."""
    return json.dumps({"keys": entries})


def manifest_json(
    endpoint: str | None = None, *, ver: str | None = WellKnownManifestVersion, **extra: Any
) -> str:
    """Serialize a WellKnownManifest projection ({ver, role, endpoint}) with ``extra``
    members over it; omit endpoint to model a valid-but-inert manifest, and pass
    ``ver=None`` to omit the version member and model a manifest with no version at all."""
    doc: dict[str, Any] = {"role": "ROLE_EXCHANGE"}
    if ver is not None:
        doc["ver"] = ver
    if endpoint is not None:
        doc["endpoint"] = endpoint
    doc.update(extra)
    return json.dumps(doc)


@dataclass
class Gate:
    """Holds each request for one path until ``opened`` is set; each held request first
    puts one item on ``arrived``."""

    opened: threading.Event = field(default_factory=threading.Event)
    arrived: queue.Queue[bool] = field(default_factory=queue.Queue)


@dataclass
class _State:
    lock: threading.Lock = field(default_factory=threading.Lock)
    wba: str | None = None
    wba_status: int = 0
    wba_hits: int = 0
    # The directory's response-signature window (created, expires); None is the wide one.
    wba_window: tuple[int, int] | None = None
    rev: str | None = None
    jwks: str | None = None
    jwks_status: int = 0
    jwks_hits: int = 0
    manifest: str | None = None
    manifest_status: int = 0
    manifest_hits: int = 0
    license: bytes | None = None
    # A path's Content-Type, where it is not application/json; None omits the header.
    content_types: dict[str, str | None] = field(default_factory=dict)
    # A path answered with a 302 to the given location instead of its document.
    redirects: dict[str, str] = field(default_factory=dict)
    gates: dict[str, Gate] = field(default_factory=dict)


def _resolve_route(state: _State, path: str) -> tuple[int, bytes] | None:  # noqa: PLR0911 — flat route table
    if path == WBA_DIRECTORY_PATH:
        state.wba_hits += 1
        if state.wba_status != 0:
            return state.wba_status, b""
        if state.wba is None:
            return 404, b""
        return 200, state.wba.encode()
    if path == REVOCATION_PATH:
        if state.rev is None:
            return 404, b""
        return 200, state.rev.encode()
    if path == JWKS_PATH:
        state.jwks_hits += 1
        if state.jwks_status != 0:
            return state.jwks_status, b""
        if state.jwks is None:
            return 404, b""
        return 200, state.jwks.encode()
    if path == WellKnownPath:
        state.manifest_hits += 1
        if state.manifest_status != 0:
            return state.manifest_status, b""
        if state.manifest is None:
            return 404, b""
        return 200, state.manifest.encode()
    if path == LICENSE_PATH:
        if state.license is None:
            return 404, b""
        return 200, state.license
    return None


class Origin:
    """A real in-process origin serving the WBA directory, revocation snapshot,
    JWKS key doc, and fora.json manifest. Each doc is independently settable so a
    test can rotate keys, publish a new revocation snapshot, or force a 500.

    ``tls=True`` serves https, which is how a ``WBAKeyResolver`` reaches it."""

    def __init__(self, *, tls: bool = False) -> None:
        self._state = _State()
        state = self._state

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                path = self.path.split("?")[0]
                gate = state.gates.get(path)
                if gate is not None:
                    gate.arrived.put(True)
                    gate.opened.wait()
                if path in state.redirects:
                    self.send_response(302)
                    self.send_header("location", state.redirects[path])
                    self.end_headers()
                    return
                with state.lock:
                    hit = _resolve_route(state, path)
                if hit is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                code, body = hit
                default_type = (
                    WBA_DIRECTORY_MEDIA_TYPE if path == WBA_DIRECTORY_PATH else "application/json"
                )
                content_type = state.content_types.get(path, default_type)
                if path == WBA_DIRECTORY_PATH and code == 200:
                    send_directory(self, body, content_type=content_type, window=state.wba_window)
                    return
                self.send_response(code)
                if content_type is not None:
                    self.send_header("content-type", content_type)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args: Any) -> None:  # silence the test server
                return

        self._server = serve(_Handler, tls=tls)
        self.port: int = self._server.server_address[1]
        self.host = self._server.host
        self.url = self._server.url
        #: The https origin a Signature-Agent member names for this origin's directory.
        #: Only an ``Origin(tls=True)`` answers it.
        self.origin = f"https://{self.host}"

    def set_wba(self, body: str) -> None:
        self._state.wba = body

    def set_wba_status(self, code: int) -> None:
        self._state.wba_status = code

    def wba_hits(self) -> int:
        return self._state.wba_hits

    def hold(self, path: str) -> Gate:
        """Hold each request for ``path`` on the returned gate until it opens."""
        gate = self._state.gates[path] = Gate()
        return gate

    def set_wba_signature_window(self, created: int, expires: int) -> None:
        """Sign the directory's response for ``[created, expires]`` (unix seconds)."""
        self._state.wba_window = (created, expires)

    def set_revocation(self, body: str) -> None:
        self._state.rev = body

    def set_jwks(self, body: str) -> None:
        self._state.jwks = body

    def set_jwks_status(self, code: int) -> None:
        self._state.jwks_status = code

    def jwks_hits(self) -> int:
        return self._state.jwks_hits

    def set_manifest(self, body: str) -> None:
        self._state.manifest = body

    def set_manifest_status(self, code: int) -> None:
        self._state.manifest_status = code

    def manifest_hits(self) -> int:
        return self._state.manifest_hits

    def connections(self) -> int:
        """How many connections the origin has accepted (``loopback.CountingServer``)."""
        return self._server.connections

    def revocation_url(self) -> str:
        return self.url + REVOCATION_PATH

    def set_license(self, body: bytes) -> None:
        self._state.license = body

    def license_url(self) -> str:
        return self.url + LICENSE_PATH

    def set_redirect(self, path: str, location: str) -> None:
        """Answer ``path`` with a 302 to ``location``."""
        self._state.redirects[path] = location

    def set_content_type(self, path: str, value: str | None) -> None:
        """Serve ``path`` with ``value`` as its Content-Type; ``None`` sends none."""
        self._state.content_types[path] = value

    def close(self) -> None:
        self._server.stop()


class MutableClock:
    """A settable ``now`` seam for the non-poller cases: ``t`` is mutated between
    resolves to expire TTLs and cross validity windows."""

    def __init__(self, start: datetime) -> None:
        self.t = start

    def __call__(self) -> datetime:
        return self.t


@dataclass
class DeterministicClock:
    """A deterministic clock for the poller test: ``now()`` is a mutable instant;
    ``after(delay)`` returns a queue that receives a value when ``advance()`` moves
    the clock to or past the scheduled instant. Port of the Go pollClock
    (func() time.Time / func(Duration) <-chan time.Time) — the poller crosses a
    boundary without sleeping."""

    _now: datetime
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _pending: list[tuple[datetime, queue.Queue[datetime]]] = field(default_factory=list)

    def now(self) -> datetime:
        with self._lock:
            return self._now

    def after(self, delay: timedelta) -> queue.Queue[datetime]:
        q: queue.Queue[datetime] = queue.Queue(maxsize=1)
        with self._lock:
            if delay <= timedelta(0):
                q.put(self._now)
                return q
            self._pending.append((self._now + delay, q))
        return q

    def advance(self, delay: timedelta) -> None:
        with self._lock:
            self._now = self._now + delay
            due = [p for p in self._pending if p[0] <= self._now]
            self._pending = [p for p in self._pending if p[0] > self._now]
            fire_at = self._now
        for _, q in due:
            q.put(fire_at)


class PollSignals:
    """Bridges the resolver's on_poll_armed / on_poll_cycle seams to the test, so
    it can wait for the poller to arm its timer, advance the clock, then wait for
    the refresh to complete — port of the Go pollSignals."""

    def __init__(self) -> None:
        self.armed: queue.Queue[bool] = queue.Queue()
        self.cycled: queue.Queue[bool] = queue.Queue()

    def on_armed(self) -> None:
        self.armed.put(True)

    def on_cycled(self) -> None:
        self.cycled.put(True)

    def cross_one(self, clk: DeterministicClock, advance: timedelta) -> None:
        self.armed.get(timeout=5)
        clk.advance(advance)
        self.cycled.get(timeout=5)


# Convenience validity-window builders around the shared anchor.
def active_jwk(x: str) -> dict[str, Any]:
    return wba_jwk(x, ANCHOR - HOUR, ANCHOR + HOUR)


def expired_jwk(x: str) -> dict[str, Any]:
    return wba_jwk(x, ANCHOR - 2 * HOUR, ANCHOR - HOUR)


def long_jwk(x: str) -> dict[str, Any]:
    return wba_jwk(x, ANCHOR - HOUR, ANCHOR + 1000 * HOUR)


NowFn = Callable[[], datetime]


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
