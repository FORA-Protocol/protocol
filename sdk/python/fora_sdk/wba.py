"""The Web Bot Auth profile of RFC 9421 request signatures, as FORA pins it:
draft-ietf-webbotauth-httpsig-protocol-01 ("WG-01"). The Python port of the Go
oracle's helpers/wba.go: the pieces of the profile the signers and the verifiers share.

- Signature-Agent is a structured-field Dictionary. The member for a signature is
  ``<label>="https://<host>/.well-known/http-message-signatures-directory"``, the URL of
  the signer's key directory, and the signature covers it as
  ``"signature-agent";key="<label>"``. Each signature's keyid is resolved in the key
  directory its own covered member names, and the signer's identity is that URL's host.
- A verifier accepts exactly that well-known URL on an https origin, and also a bare
  https origin, which it completes to the well-known URL. Any other URL is refused. A
  member that carries parameters is ignored (WG-01 §5.2.1), so a signature whose covered
  member carries any names no directory and is refused.
- Every signature carries created, expires, keyid, alg="ed25519" and
  tag="web-bot-auth"; a FORA signer adds a fresh nonce, and the window is at most
  :data:`MAX_SIGNATURE_LIFETIME`.
- A verifier also accepts the legacy sf-string form of Signature-Agent, covered as
  plain ``"signature-agent"``, on a request carrying one signature, a member key that
  differs from the label, no nonce, and no alg, when the Ed25519 key decides the
  algorithm. An alg that is present must be ed25519. It refuses the bare unquoted value
  the v1.0.8 SDKs sent.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from . import _wbadir, sfv
from ._hostref import _redact_userinfo
from ._sigbase import (
    MissingSignatureError,
    MissingSignatureInputError,
    component,
    component_name,
    component_param,
    header_lines,
    plain,
    render_component,
)
from .refusal import TokenRefusalError, refusal_reason
from .wire import WBATag

if TYPE_CHECKING:
    from collections.abc import Mapping

    from ._sigbase import SigParams

#: The longest window (``expires - created``, in seconds) a FORA signer gives a request
#: signature. A signature is never a long-lived credential.
MAX_SIGNATURE_LIFETIME = 300

_SIGNATURE_AGENT = "signature-agent"
#: The components a FORA RPC signature must cover beyond the Web Bot Auth base. The
#: signature's own Signature-Agent member is checked by signature_directory.
_RPC_COMPONENTS: tuple[str, ...] = ("@method", "@target-uri", "content-digest", "authorization")


class SignatureProfileError(ValueError):
    """Base of the refusals of a signature's form under the Web Bot Auth profile.

    The signing helpers raise the sign-side ones before anything is signed, and the
    client reports each of them as a malformed call, never as a peer that did not
    answer.
    """


class SignatureAgentRequiredError(TokenRefusalError, SignatureProfileError):
    """A signing call given no Signature-Agent value. Every Web Bot Auth signature names
    its signer's key directory (Go ``ErrSignatureAgentRequired``)."""

    fixed_reason = "signature_agent_required"


class SignatureAgentNotOriginError(TokenRefusalError, SignatureProfileError):
    """A Signature-Agent value whose scheme and authority are not the ASCII serialization
    of an https origin: ``https://host[:port]``, lowercase, with no credentials, no default
    port and no trailing dot on the host (Go ``ErrSignatureAgentNotOrigin``)."""

    fixed_reason = "signature_agent_not_origin"


class SignatureAgentNotKeyDirectoryError(TokenRefusalError, SignatureProfileError):
    """A Signature-Agent value that is an https origin followed by something other than the
    well-known key directory path: another path (even ``/``), a query or a fragment. WG-01
    lets a key set live at any URL, but an arbitrary path does not name the host's
    operator, and FORA identity is the host, so FORA accepts only the well-known URL and
    the bare origin (Go ``ErrSignatureAgentNotKeyDirectory``)."""

    fixed_reason = "signature_agent_not_key_directory"


class SignatureAgentFormError(TokenRefusalError, SignatureProfileError):
    """A Signature-Agent the profile does not accept: the bare unquoted value, a member
    the signature names but the dictionary does not carry, a member that is not a String,
    a member that carries parameters (:class:`SignatureAgentIgnoredError`), the legacy
    String form on a request carrying more than one signature, a signature covering
    several members none of which is keyed to its label, or, when appending, a
    Signature-Agent that is not a dictionary (Go ``ErrSignatureAgentForm``)."""

    fixed_reason = "signature_agent_form"


class SignatureAgentIgnoredError(SignatureAgentFormError):
    """The Signature-Agent member a signature covers carries parameters. WG-01 §5.2.1 has
    a verifier ignore such a member, so the signature names no key directory (Go
    ``ErrSignatureAgentIgnored``)."""

    fixed_reason = "signature_agent_ignored"


class SignatureLabelError(SignatureProfileError):
    """A signature label that is not a structured-field key, or one already used by a
    signature or a Signature-Agent member on the request (Go ``ErrSignatureLabel``)."""


class SignatureLifetimeError(TokenRefusalError, SignatureProfileError):
    """A signing window that is not positive or is longer than
    :data:`MAX_SIGNATURE_LIFETIME` (Go ``ErrSignatureLifetime``)."""

    fixed_reason = "signature_lifetime"


class InvalidNonceError(SignatureProfileError):
    """A nonce with a character outside the base64url alphabet (Go ``ErrInvalidNonce``).
    The three SDKs apply the same rule, so a nonce one accepts is written as the same
    bytes by all three, and a quote cannot end the quoted parameter early."""


class SignatureTagError(SignatureProfileError):
    """A signature with no tag, or a tag other than ``web-bot-auth`` (Go
    ``ErrSignatureTag``)."""


class MissingComponentError(SignatureProfileError):
    """A signature that does not cover a component the route requires."""

    def __init__(self, component_name: str) -> None:
        super().__init__(f"required covered component missing: {component_name}")
        #: The lowercase name of the component the signature omits.
        self.component = component_name


#: The reason tokens of the refusals of the Signature-Agent member a signature covers: a
#: form the profile refuses, a member that carries parameters, a value that is not an https
#: origin, and one that names another URL. SignatureAgentRequiredError is not one: a signer
#: refuses to sign without a value, so no request carries that refusal.
_MEMBER_RULES = frozenset(
    cls.fixed_reason
    for cls in (
        SignatureAgentFormError,
        SignatureAgentIgnoredError,
        SignatureAgentNotOriginError,
        SignatureAgentNotKeyDirectoryError,
    )
)


def _member_rule(reason: str) -> bool:
    """Whether ``reason`` refuses the Signature-Agent member a signature covers: the one
    statement of which refusals those are (Go ``wbadir.MemberRule``)."""
    return reason in _MEMBER_RULES


def check_https_origin(s: str) -> None:
    """Refuse ``s`` unless it is the ASCII serialization of an https origin, the origin a
    Signature-Agent key directory is served from.

    Accepted: ``https://`` then a lowercase host (an IP literal allowed, an IPv6 one in
    brackets) and, only when it is not 443, ``:port``. Anything else raises
    :class:`SignatureAgentNotOriginError`: another scheme, uppercase, a path (even
    ``/``), a query, a fragment, credentials, a host that ends in a dot (``agent.example.``,
    another spelling of ``agent.example``), or a non-ASCII host, which an origin carries
    punycoded. The Python port of Go ``CheckHTTPSOrigin``.
    """
    why = _wbadir.origin_refusal(s)
    if why is not None:
        shown = _redact_userinfo(s)  # a Signature-Agent can carry a credential
        raise SignatureAgentNotOriginError(f"{shown!r} {why}")


def _read_key_directory(value: str) -> str:
    """The https origin of the key directory a Signature-Agent ``value`` names (Go
    ``wbadir.ReadKeyDirectory``), the one reader of such a value.

    Two values name one: the well-known URL
    ``https://<origin>/.well-known/http-message-signatures-directory``, the form WG-01
    signers send, and the bare origin ``https://<origin>``, which FORA completes to that URL
    (part of FORA's listed Signature-Agent departure; the identity is the host in both
    readings). ``<origin>`` is what :func:`check_https_origin` accepts. Another scheme, or an
    authority that is not such an origin, raises :class:`SignatureAgentNotOriginError`; an
    https origin followed by another path, a query or a fragment raises
    :class:`SignatureAgentNotKeyDirectoryError`.
    """
    split = _wbadir.split_origin(value)
    if split is None:
        shown = _redact_userinfo(value)  # a Signature-Agent can carry a credential
        raise SignatureAgentNotOriginError(f"{shown!r} does not start with https://")
    origin, tail = split
    check_https_origin(origin)
    why = _wbadir.tail_refusal(tail)
    if why is not None:
        raise SignatureAgentNotKeyDirectoryError(f"{value!r} {why}")
    return origin


def _signer_key_directory(value: str) -> str:
    """The key directory URL the member of a signer configured with ``value`` names:
    ``value`` is the bare https origin of its key directory or that directory's well-known
    URL (Go ``checkSignatureAgent``). Raises :class:`SignatureAgentRequiredError` for no
    value, and what :func:`_read_key_directory` raises for one that names no key directory.
    """
    if value == "":
        raise SignatureAgentRequiredError(
            "a signature needs the signer's Signature-Agent key directory"
        )
    return _wbadir.url(_read_key_directory(value))


def valid_label(label: str) -> bool:
    """Whether ``label`` is a structured-field key (RFC 8941 §3.1.2)."""
    try:
        sfv.serialize_key(label)
    except sfv.StructuredFieldError:
        return False
    return True


def valid_nonce(nonce: str) -> bool:
    """Whether ``nonce`` is empty or uses only base64url characters (A-Z a-z 0-9 - _)."""
    return all(c.isascii() and (c.isalnum() or c in "-_") for c in nonce)


def signature_agent_member(label: str, key_directory: str) -> str:
    """One Signature-Agent dictionary member for ``label``. ``key_directory`` is the URL
    :func:`_signer_key_directory` returns, so it carries no character a String would
    escape."""
    return f'{label}="{key_directory}"'


def signature_agent_component(label: str) -> sfv.Item:
    """The covered-component identifier binding a signature to its own member."""
    return component(_SIGNATURE_AGENT, key=label)


def used_labels(headers: Mapping[str, str]) -> set[str]:
    """Every label already on the request: the members of Signature-Input and Signature
    and the keys of a Signature-Agent dictionary. A new signature takes a label none of
    them uses, so its member cannot collide with another signature's."""
    used: set[str] = set()
    for name in ("signature-input", "signature", _SIGNATURE_AGENT):
        lines = header_lines(headers, name)
        if not lines:
            continue
        try:
            used.update(sfv.parse_dictionary(lines))
        except sfv.StructuredFieldError:
            continue
    return used


def next_free_label(headers: Mapping[str, str]) -> str:
    """``sigN`` for the smallest N >= 1 no label on the request uses."""
    used = used_labels(headers)
    n = 1
    while f"sig{n}" in used:
        n += 1
    return f"sig{n}"


def signature_agent_dictionary(headers: Mapping[str, str]) -> dict[str, sfv.Member]:
    """The request's Signature-Agent as a Dictionary, its field lines joined. An absent
    or empty header is an empty dictionary; one that does not parse as a Dictionary,
    such as the legacy String form, raises :class:`SignatureAgentFormError`."""
    lines = header_lines(headers, _SIGNATURE_AGENT)
    if ", ".join(lines).strip() == "":
        return {}
    try:
        return sfv.parse_dictionary(lines)
    except sfv.StructuredFieldError as exc:
        raise SignatureAgentFormError(f"Signature-Agent is not a dictionary: {exc}") from exc


def _directory_from_member(member: sfv.Member, key: str) -> str:
    """A Signature-Agent dictionary member read as the origin of the key directory it names,
    by the member rule :func:`_item_directory` states. An inner list names no directory."""
    if isinstance(member, sfv.InnerList):
        raise SignatureAgentFormError(f"member {key!r} is an inner list")
    return _item_directory(member, f"member {key!r}")


def _item_directory(item: sfv.Item, what: str) -> str:
    """The WG-01 member rule, shared by a dictionary member and the legacy String, so both
    refuse a value with the same token. In order: an item that carries parameters is
    ignored (WG-01 §5.2.1), which leaves the signature covering it with no directory; an
    item that is not a String is refused; and a String must be a value
    :func:`_read_key_directory` accepts. ``what`` names the item in the error."""
    if item.params:
        raise SignatureAgentIgnoredError(f"{what} carries parameters, so it is ignored")
    if not isinstance(item.value, str):
        raise SignatureAgentFormError(f"{what} is not a String")
    return _read_key_directory(item.value)


def _legacy_directory(headers: Mapping[str, str]) -> str:
    """A Signature-Agent in the legacy form: one String, covered as plain
    ``"signature-agent"``, which WG-01 §5.2.1 lets a verifier treat as a one-member
    dictionary, so the member rule applies (:func:`_item_directory`). The bare unquoted
    value the v1.0.8 SDKs sent parses as a Token and is refused."""
    lines = header_lines(headers, _SIGNATURE_AGENT)
    if not lines:
        raise MissingComponentError(_SIGNATURE_AGENT)
    try:
        item = sfv.parse_item(", ".join(lines))
    except sfv.StructuredFieldError as exc:
        raise SignatureAgentFormError(f"Signature-Agent is not a String: {exc}") from exc
    return _item_directory(item, "the legacy form")


def _covered_members(p: SigParams) -> tuple[list[str], int]:
    """The keys of the Signature-Agent members ``p`` covers, and how many times it
    covers the field plainly. Any other parameter is a form the profile refuses."""
    keyed: list[str] = []
    plain_count = 0
    for c in p.covered:
        if component_name(c).lower() != _SIGNATURE_AGENT:
            continue
        key = component_param(c, "key")
        if key and len(c.params) == 1:
            keyed.append(key)
        elif not c.params:
            plain_count += 1
        else:
            raise SignatureAgentFormError("unsupported parameter on the signature-agent component")
    return keyed, plain_count


def signature_directory(headers: Mapping[str, str], p: SigParams, sig_count: int) -> str:
    """The https origin of the key directory a signature names: the Signature-Agent
    member it covers.

    A signature covering exactly one member follows it, whatever its key, because the
    profile accepts a member key that differs from the label. A signature that covers an
    earlier one also covers that one's member (WG-01 §5.2.2), so among several the one
    keyed to its own label is followed; none keyed to it is a form error. The legacy
    String form, covered as plain ``"signature-agent"``, is accepted only on a request
    carrying one signature (``sig_count``). The Python port of Go ``signatureDirectory``.
    """
    keyed, plain_count = _covered_members(p)
    if plain_count == 0 and not keyed:
        raise MissingComponentError(_SIGNATURE_AGENT)
    if plain_count > 1 or (plain_count == 1 and keyed):
        raise SignatureAgentFormError("the signature covers Signature-Agent in more than one form")
    if plain_count == 1:
        if sig_count > 1:
            raise SignatureAgentFormError(
                "the legacy String form is accepted only on a request carrying one signature"
            )
        return _legacy_directory(headers)
    key = keyed[0]
    if len(keyed) > 1:
        if p.label not in keyed:
            raise SignatureAgentFormError(
                f"{p.label} covers several Signature-Agent members and none keyed to its label"
            )
        key = p.label
    if not header_lines(headers, _SIGNATURE_AGENT):
        raise MissingComponentError(_SIGNATURE_AGENT)
    member = signature_agent_dictionary(headers).get(key)
    if member is None:
        raise SignatureAgentFormError(f"no member {key!r}")
    return _directory_from_member(member, key)


def _rpc_covered(label: str) -> tuple[sfv.Item, ...]:
    """The covered set of a FORA RPC signature labelled ``label``: the components in
    ``_RPC_COMPONENTS`` and the signature's own Signature-Agent member."""
    return (*plain(*_RPC_COMPONENTS), signature_agent_component(label))


def accept_signature() -> str:
    """The Accept-Signature value a FORA verifier answers a refused RPC signature with:
    the components a FORA RPC signature must cover, the dictionary form of
    Signature-Agent, and the created, expires and tag parameters (RFC 9421 §5.1,
    WG-01 §5.3)."""
    covered = _rpc_covered("sig1")
    listed = " ".join(render_component(c) for c in covered)
    return f'sig1=({listed});created;expires;tag="{WBATag}"'


def accept_signature_for(exc: BaseException) -> str | None:
    """The Accept-Signature value a verifier answers ``exc`` with, or None when it
    answers with none.

    It does for every refusal the client can fix by signing again as the profile
    requires: a request carrying no signature, a signature that omits a required
    component, a signature with the wrong tag, and a refused Signature-Agent member,
    whatever its rule (:func:`_member_rule`). It does not for a signature that is well
    formed and fails for any other reason: a malformed Signature-Input, a bad signature,
    an unknown key, a stale window, a replay, a hop budget or a broken chain.
    """
    refused_form = (
        MissingComponentError,
        MissingSignatureInputError,
        MissingSignatureError,
        SignatureTagError,
    )
    if isinstance(exc, refused_form) or _member_rule(refusal_reason(exc)):
        return accept_signature()
    return None
