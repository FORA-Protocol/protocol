"""RFC 9421 Ed25519 request signing + verification under the Web Bot Auth profile —
pure, IO-free L1 helper.

The byte oracle is the Go ``SignRequest`` / ``AppendSignature`` (sdk/go/helpers/sign.go)
over ``buildSignatureBase`` (sigbase.go), and ``VerifyRequest`` (verify.go). The port
produces, byte for byte, the signature base, Signature-Input, Signature and
Signature-Agent the Go oracle emits, pinned to the shared
sdk/go/helpers/testdata/sign-request-vectors.json and multisig-chain-vectors.json.

One signature labelled L, by an agent whose key directory is on the https origin O::

    Signature-Agent: L="O/.well-known/http-message-signatures-directory"
    Signature-Input: L=("@method" "@target-uri" "content-digest" "authorization"
                        "signature-agent";key="L");created=C;expires=E;keyid="K";
                        alg="ed25519";nonce="N";tag="web-bot-auth"
    Signature: L=:<standard base64>:

The covered set is the FORA RPC set (@method and @target-uri bind the verb and the
destination, content-digest the body, authorization the bearer) plus the signature's
own Signature-Agent member, which names the directory a verifier resolves the keyid
in. ``created``/``expires`` are INJECTED — sign reads no wall clock — and the window is
at most :data:`~fora_sdk.wba.MAX_SIGNATURE_LIFETIME`. ``@target-uri`` is the supplied
absolute URL verbatim.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ._sigbase import (
    SignatureCheckError,
    SigParams,
    build_signature_base,
    content_digest,
    cover_earlier,
    joined_header,
    parse_all_signatures,
    signature_input_inner,
    signature_member,
)
from ._sigverify import failure_reason, verify_first
from ._verified_request import VerifiedRequest
from .http_request import HttpRequest

# The framework-agnostic SERVER-verify faces live in server_verify.py (they compose the
# shared verification core with the injected resolver / replay store / clock).
# Re-export them here so a Broker/Exchange imports the whole request-verify surface —
# primitive + server entry — from fora_sdk.httpsig.
from .server_verify import (
    MultisigVerdict,
    RejectReason,
    ReplayStore,
    verify_multisig_request_server,
    verify_request_server,
)
from .wba import (
    MAX_SIGNATURE_LIFETIME,
    InvalidNonceError,
    MissingComponentError,
    SignatureLabelError,
    SignatureLifetimeError,
    SignatureProfileError,
    _rpc_covered,
    _signer_key_directory,
    accept_signature_for,
    next_free_label,
    signature_agent_dictionary,
    signature_agent_member,
    used_labels,
    valid_label,
    valid_nonce,
)
from .wire import WBATag


@dataclass(frozen=True)
class SignOptions:
    """What one request signature declares, the Python peer of Go ``helpers.SignOptions``.

    ``created``/``expires`` are injected unix seconds. ``signature_agent`` is the signer's
    key directory, required: its well-known URL,
    ``"https://agent.example/.well-known/http-message-signatures-directory"``, or the bare
    https origin ``"https://agent.example"``, which is completed to that URL.
    ``nonce``, when non-empty, is emitted as the RFC 9421 ``nonce`` parameter. ``label``
    names the signature; empty takes the default of the function that signs.
    ``cover_previous`` is read by :func:`append_signature` only.
    """

    created: int
    expires: int
    signature_agent: str = ""
    nonce: str = ""
    label: str = ""
    cover_previous: bool = False


@dataclass(frozen=True)
class SignedRequest:
    """The RFC 9421 headers + the signature base produced for a request.

    EVERY covered header is here, at the value that entered the base, so a caller
    attaching what this returns sends what was signed. The oracle reaches the same place
    by mutating the request it was handed (``helpers.SignRequest``), which is why it has
    no such field to omit. See docs/design-history.md, "A covered header the peer never
    receives is not bound".
    """

    content_digest: str
    signature_input: str
    signature: str
    signature_base: str
    #: Echoed from the request. Empty is a value, not an absence, and REQUIRED, no
    #: default: a field that can be left out re-creates the "empty is a safe default"
    #: assumption the transport relies on this echo to remove.
    authorization: str
    #: The Signature-Agent header value to send: the request's dictionary with this
    #: signature's member ``<label>="<key directory URL>"`` in it.
    signature_agent: str


def _check_sign_options(options: SignOptions, label: str) -> str:
    """Refuse what no conformant signature can carry, and return the key directory URL the
    signature's member names: a Signature-Agent value that names no key directory
    (:func:`~fora_sdk.wba._signer_key_directory`), an unusable label, or a window that is
    not positive or longer than MAX_SIGNATURE_LIFETIME."""
    key_directory = _signer_key_directory(options.signature_agent)
    if not valid_label(label):
        raise SignatureLabelError(f"signature label is not a structured-field key: {label!r}")
    life = options.expires - options.created
    if options.created <= 0 or life <= 0 or life > MAX_SIGNATURE_LIFETIME:
        raise SignatureLifetimeError(
            f"signature lifetime must be positive and at most {MAX_SIGNATURE_LIFETIME}s: "
            f"created={options.created} expires={options.expires}"
        )
    return key_directory


def _sign(
    request: HttpRequest,
    *,
    headers: dict[str, str],
    params: SigParams,
    signer_seed: bytes,
) -> tuple[str, str, str]:
    """Build the base for ``params``, sign it; return (base, input member, sig member)."""
    if not valid_nonce(params.nonce):
        raise InvalidNonceError("nonce must use only base64url characters")
    base = build_signature_base(request.method, request.url, headers, params)
    sig = Ed25519PrivateKey.from_private_bytes(signer_seed).sign(base.encode())
    member_input = f"{params.label}={signature_input_inner(params)}"
    member_sig = signature_member(params.label, sig)
    return base, member_input, member_sig


def sign_request(
    request: HttpRequest, *, signer_seed: bytes, keyid: str, options: SignOptions
) -> SignedRequest:
    """Sign a request as a FORA RPC under the Web Bot Auth profile; return the headers.

    The emitted Signature-Agent is the one-member dictionary
    ``<label>="<key directory URL>"``, from ``options.signature_agent``, and the signature
    covers that member. The label
    defaults to ``sig1``. Signatures already on the request are ignored.

    Authorization is always bound: the request's ``authorization`` header, or the empty
    string when it has none, which BINDS that emptiness. The header is still emitted and
    still sent; an absent header is a different thing entirely and a verifier refuses it.

    Ed25519 is deterministic and the timestamps have one-second resolution, so identical
    requests signed in the same second produce the same signature and a replay store
    refuses the second. The helper reads no RNG: a caller that needs unique signatures
    supplies a fresh ``options.nonce`` (``SigningTransport`` does).

    Raises :class:`~fora_sdk.wba.SignatureAgentRequiredError`,
    :class:`~fora_sdk.wba.SignatureAgentNotOriginError`,
    :class:`~fora_sdk.wba.SignatureAgentNotKeyDirectoryError`,
    :class:`~fora_sdk.wba.SignatureLabelError`,
    :class:`~fora_sdk.wba.SignatureLifetimeError` or
    :class:`~fora_sdk.wba.InvalidNonceError`, before anything is signed.
    """
    label = options.label or "sig1"
    key_directory = _check_sign_options(options, label)
    headers = {
        "content-digest": content_digest(request.body),
        "authorization": joined_header(request.headers, "authorization") or "",
        "signature-agent": signature_agent_member(label, key_directory),
    }
    params = _request_params(label, keyid, options)
    return _signed_request(request, headers=headers, params=params, signer_seed=signer_seed)


def _request_params(label: str, keyid: str, options: SignOptions) -> SigParams:
    """The parameters of a FORA RPC signature labelled ``label``."""
    return SigParams(
        label=label,
        covered=_rpc_covered(label),
        keyid=keyid,
        alg="ed25519",
        created=options.created,
        expires=options.expires,
        nonce=options.nonce,
        tag=WBATag,
    )


def append_signature(
    request: HttpRequest, *, signer_seed: bytes, keyid: str, options: SignOptions
) -> SignedRequest:
    """Add a signature to a request WITHOUT disturbing any signature already on it, the
    Python port of Go ``helpers.AppendSignature``.

    The signatures already on the request are its Signature-Input, Signature and
    Signature-Agent headers. The new signature's member
    ``<label>="<signature_agent>"`` is appended to the Signature-Agent dictionary, and
    its Signature-Input and Signature members to theirs; the returned values are the
    whole new headers. The label defaults to the first ``sigN`` no signature or member
    on the request uses; an explicit one must be a free structured-field key.

    The new signature covers its own request components and its own member only, unless
    ``options.cover_previous`` is set: then it also covers the LAST signature already on
    the request completely, as WG-01 §5.2.2 permits a party that forwards a request
    unchanged — every component that signature lists, its Signature member and its
    Signature-Input member. With no earlier signature it is a no-op, and appending to an
    unsigned request produces the same headers as :func:`sign_request`.

    A Signature-Agent that is not a dictionary, such as an agent's legacy String form,
    raises :class:`~fora_sdk.wba.SignatureAgentFormError`: a String cannot take a second
    member, and rewriting it would break the earlier signature. The other refusals are
    those of :func:`sign_request`, plus :class:`~fora_sdk.wba.SignatureLabelError` for a
    label already in use.
    """
    prev = {
        name: value
        for name in ("signature-input", "signature", "signature-agent")
        if (value := joined_header(request.headers, name) or "").strip() != ""
    }
    label = options.label or next_free_label(prev)
    key_directory = _check_sign_options(options, label)
    if label in used_labels(prev):
        raise SignatureLabelError(f"signature label {label!r} is already in use on the request")
    signature_agent_dictionary(prev)
    earlier = _last_signature(prev) if options.cover_previous else None
    agent = signature_agent_member(label, key_directory)
    if "signature-agent" in prev:
        agent = prev["signature-agent"].strip() + ", " + agent
    params = _request_params(label, keyid, options)
    if earlier is not None:
        params = replace(params, covered=tuple(cover_earlier(list(params.covered), earlier)))
    headers = {
        **prev,
        "content-digest": content_digest(request.body),
        "authorization": joined_header(request.headers, "authorization") or "",
        "signature-agent": agent,
    }
    return _signed_request(
        request,
        headers=headers,
        params=params,
        signer_seed=signer_seed,
        prev=prev,
    )


def _last_signature(prev: dict[str, str]) -> SigParams | None:
    """The last signature on the request in header order, or None when it has none."""
    if "signature-input" not in prev:
        return None
    try:
        all_params, _ = parse_all_signatures(prev)
    except SignatureCheckError as exc:
        raise ValueError(f"cover previous signature: {exc}") from exc
    return all_params[-1]


def _signed_request(
    request: HttpRequest,
    *,
    headers: dict[str, str],
    params: SigParams,
    signer_seed: bytes,
    prev: dict[str, str] | None = None,
) -> SignedRequest:
    """Sign ``headers`` and return the headers to send: the digest, the authorization and
    the Signature-Agent dictionary as they went into the base, and the new signature's
    members added to those of ``prev``, the signatures already on the request."""
    prev = prev or {}
    base, member_input, member_sig = _sign(
        request, headers=headers, params=params, signer_seed=signer_seed
    )
    return SignedRequest(
        content_digest=headers["content-digest"],
        signature_input=_append_member(prev.get("signature-input"), member_input),
        signature=_append_member(prev.get("signature"), member_sig),
        signature_base=base,
        authorization=headers["authorization"],
        signature_agent=headers["signature-agent"],
    )


def _append_member(existing: str | None, member: str) -> str:
    return f"{existing.strip()}, {member}" if existing else member


def verify_request(request: HttpRequest, *, pubkey: bytes, now: int) -> VerifiedRequest:
    """Verify the request's first RFC 9421 signature against ``pubkey`` at ``now``.

    ``request.headers`` carries the signature headers as they were received. Every rule
    of the profile applies, as in Go ``helpers.VerifyRequest``: alg, when present,
    ed25519; tag web-bot-auth; the FORA RPC components and the signature's own
    Signature-Agent member covered; the member naming a key directory; the digest; the
    created/expires window; and the Ed25519 signature over the rebuilt base. Pure: the
    key and ``now`` are injected. The verdict reports the directory the member names,
    and, for the refusals the profile answers that way, the Accept-Signature value.
    """
    try:
        verified = verify_first(request, lambda _directory, _keyid: pubkey, now=now)
    except (SignatureCheckError, SignatureProfileError) as exc:
        return VerifiedRequest(
            valid=False,
            reason=failure_reason(exc),
            accept_signature=accept_signature_for(exc),
            missing_component=exc.component if isinstance(exc, MissingComponentError) else None,
        )
    return VerifiedRequest(
        valid=True,
        signature_agent=verified.signature_agent,
        key_directory=verified.key_directory,
    )


__all__ = [
    "HttpRequest",
    "MultisigVerdict",
    "RejectReason",
    "ReplayStore",
    "SignOptions",
    "SignedRequest",
    "VerifiedRequest",
    "append_signature",
    "content_digest",
    "sign_request",
    "verify_multisig_request_server",
    "verify_request",
    "verify_request_server",
]
