"""Wire constants shared across the SDK — Python port of the sdk/go oracle
(helpers/constants.go + core/requestid.go). Encoding is negotiated per hop via
Content-Type: application/proto for binary, application/json for
canonical proto-JSON. The Go layer splits RequestIDHeader across
helpers/constants.go and core/requestid.go; the single Python module exposes all
of them once. Pinned to wire-constants-vectors.json.

Also home to the pure receive-side rule for ``WellKnownManifest.ver``, so the
constant and the check that reads it sit together.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from wire import version as _version

from .refusal import RefusalError

if TYPE_CHECKING:
    from pydantic import BaseModel

#: Content-Type for binary protobuf bodies.
ContentTypeProto = "application/proto"
#: Content-Type for canonical proto-JSON bodies.
ContentTypeJSON = "application/json"
#: Header carrying the Connect unary protocol version.
ConnectProtocolVersionHeader = "Connect-Protocol-Version"
#: The only Connect protocol version FORA speaks.
ConnectProtocolVersion = "1"
#: The FORA protocol version stamped on the ``ver`` field of every FORA message
#: — NOT the Connect transport version above. It re-exports
#: ``wire.version.PROTOCOL_VERSION``, which buf generates from the
#: ``(fora.v1.protocol_version)`` option of ``fora.proto``, the one place the
#: value is written; receivers treat ``ver`` as advisory. The
#: ``/.well-known/fora.json`` document carries its own version in a separate
#: namespace, which this constant does NOT supply — that is
#: :data:`WellKnownManifestVersion`.
ProtocolVersion = _version.PROTOCOL_VERSION
#: The version of the ``/.well-known/fora.json`` DOCUMENT layout, stamped on
#: ``WellKnownManifest.ver`` by every party that serves one. It re-exports
#: ``wire.version.WELL_KNOWN_MANIFEST_VERSION``, which buf generates from the
#: ``(fora.v1.well_known_manifest_version)`` option of ``fora.proto``. A namespace
#: separate from :data:`ProtocolVersion` and never derived from it: a change to
#: the manifest layout bumps both numbers, a protocol change that leaves the
#: manifest untouched bumps only ``ProtocolVersion``. The receive-side check a
#: manifest reader applies is :func:`manifest_version_refusal`.
WellKnownManifestVersion = _version.WELL_KNOWN_MANIFEST_VERSION
#: Header correlating a request across services and the edge.
RequestIDHeader = "X-Request-ID"
#: Header naming the key directory of each request signature: a structured-field
#: Dictionary whose member
#: ``<label>="https://<host>/.well-known/http-message-signatures-directory"`` each signature
#: covers.
SignatureAgentHeader = "Signature-Agent"
#: The RFC 9421 ``tag`` every Web Bot Auth request signature carries.
WBATag = "web-bot-auth"
#: The ``tag`` a key directory's response signature carries (WG-01 Appendix B.1).
DirectoryResponseTag = "http-message-signatures-directory"
#: The RFC 9421 §5.1 field a verifier answers with when it refuses a signature for a
#: missing component or a form it does not accept, naming what it requires
#: (WG-01 §5.3). Its value is :func:`fora_sdk.wba.accept_signature`.
AcceptSignatureHeader = "Accept-Signature"
#: Header carrying the fetcher's raw Ed25519 public key on a PoP GET. Canonical
#: (Go) casing; HTTP field names are case-insensitive, so lookups lowercase it —
#: see ``AGENT_KEY_HEADER`` in ``pop``, which derives from this rather than
#: restating the string.
AgentKeyHeader = "X-FORA-Agent-Key"
#: Path of the discovery document on every Exchange host. The one bootstrap
#: coordinate: a client holding only a hostname fetches
#: ``{scheme}://{host}{WellKnownPath}`` to learn the endpoint and the keys, so
#: the three SDKs agreeing on it is the precondition for interop, not a
#: tidiness concern.
#: ``WellKnownManifestVersion`` versions the document's content; ``WellKnownPath``
#: specifies where it is served.
WellKnownPath = "/.well-known/fora.json"
#: Edge discovery header pointing an agent the edge refused with 403 at the
#: publisher's manifest: the absolute URL of its ``/.well-known/fora.json``. See
#: "Edge discovery headers" in fora.proto, and
#: :func:`fora_sdk.parse_discovery_hint`.
ContentRulesHeader = "X-Content-Rules"
#: Edge discovery header naming, on the same 403, one Exchange that sells the
#: content directly, as a bare domain in the form of ``Offer.exchange``. An
#: optimisation over ``ContentRulesHeader`` and never authorization: the manifest
#: stays the authority on who sells.
ExchangeHeader = "X-FORA-Exchange"


def _parse_major(ver: str) -> str | None:
    """The MAJOR run of a MAJOR.MINOR string, or None when ``ver`` is not one.

    Both runs must be non-empty ASCII digits joined by exactly one dot; a missing
    minor, a patch component, a leading ``v``, surrounding whitespace or a
    non-digit is not a version this rule recognises.
    """
    major, dot, minor = ver.partition(".")
    if not dot or not major.isascii() or not major.isdigit():
        return None
    if not minor.isascii() or not minor.isdigit():
        return None
    return major


def _refused(message: str) -> RefusalError:
    return RefusalError("unsupported_manifest_version", message)


def manifest_version_refusal(ver: object) -> RefusalError | None:
    """The receive-side rule for ``WellKnownManifest.ver``, as a pure verdict.

    Returns ``None`` when the document is accepted — its MAJOR equals the major of
    :data:`WellKnownManifestVersion`, whatever the MINOR. Otherwise returns a
    :class:`~fora_sdk.RefusalError` with the token ``unsupported_manifest_version``, whose
    message is the reason: an unrecognised major, a value that is not ``MAJOR.MINOR``, or an
    absent member (``None``, or any non-string, is how a missing ``ver`` arrives
    from ``json.loads``). Absent is refused because a document with no version is
    one whose layout the reader cannot classify. Why a minor is accepted, and why
    the gate runs before any other member is read and fails closed, is stated once
    on ``WellKnownManifest.ver`` in the proto.

    The message names the value found so an operator can tell a version mismatch
    from a network failure, clipped to :data:`_MAX_ECHOED_VER` characters: the body
    is read up to 1 MiB and a refusal is never cached, so an unclipped echo would
    let a hostile origin size every error. The three SDK languages pin this verdict
    to a shared corpus. The exception a resolver raises for a refusal is
    :class:`fora_sdk.resolvers.errors.ManifestVersionRefusedError`.
    """
    accept_major = _parse_major(WellKnownManifestVersion)
    if accept_major is None:  # pragma: no cover - a malformed constant is a bug
        msg = f"WellKnownManifestVersion is not MAJOR.MINOR: {WellKnownManifestVersion!r}"
        raise RuntimeError(msg)
    if not isinstance(ver, str) or ver == "":
        return _refused(f"ver is absent, accept major {accept_major}")
    major = _parse_major(ver)
    if major is None:
        return _refused(f"ver {_echo_ver(ver)!r} is not MAJOR.MINOR, accept major {accept_major}")
    if major != accept_major:
        return _refused(f"ver {_echo_ver(ver)!r} has major {major}, accept major {accept_major}")
    return None


#: How much of a refused ``ver`` an error message repeats. Go and TS clip at the
#: same length, so an operator reading three SDKs' logs sees the same prefix.
_MAX_ECHOED_VER = 64


def _echo_ver(ver: str) -> str:
    return ver if len(ver) <= _MAX_ECHOED_VER else ver[:_MAX_ECHOED_VER] + "..."


def to_wire(model: BaseModel) -> dict[str, Any]:
    """Render a generated wire model as the JSON object the SDK sends.

    Only the fields the caller set are rendered, under their proto field names. A
    declared default such as ``ver: ""`` stays off the wire: sending it would put a field
    on the message the caller never set, and an empty ``ver`` reads as a protocol version
    the sender does not speak. Every verb that accepts a model serializes it here, so a
    model and the equivalent dict reach the wire as the same bytes.
    """
    return model.model_dump(mode="json", exclude_unset=True)
