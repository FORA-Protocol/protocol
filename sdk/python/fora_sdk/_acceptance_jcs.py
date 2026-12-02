"""Acceptance signing, re-pinned to JCS: the canonicalizer and the sign/verify of an
agent's detached acceptance of one offer and of a whole request (mirror sdk/go helpers).

The acceptance is signed over the SAME ``JCS(protojson(...))`` canonicalization the offer
signature uses (RFC 8785, through the vetted ``rfc8785`` library), superseding the old L1
proto-binary form. :mod:`fora_sdk.core` re-exports every public name here.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Callable

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

#: ACCEPTANCE_SIGNATURE_ALGORITHM — the JOSE/JWA algorithm identifier advertised on signed
#: acceptances. Always EdDSA for Ed25519 (mirror the Go constant).
ACCEPTANCE_SIGNATURE_ALGORITHM = "EdDSA"


# ---------------------------------------------------------------------------
# Acceptance signing, re-pinned to JCS (supersedes the L1 proto-binary form).
# ---------------------------------------------------------------------------


def _require_named_requester(requester_id: str, requester_domain: str) -> None:
    """Refuse an acceptance whose canonical bytes would name an empty requester.

    ``Requester.id`` and ``Requester.domain`` are both REQUIRED, and an acceptance binds the
    agent's consent to the requester its bytes name, so bytes naming an empty one bind it
    to nobody. On a purchase a Broker relays, the acceptance is the only agent signature the
    Exchange sees, and the Exchange resolves the verification key from the requester
    domain. Both acceptances (offer and request) run this before rendering, so neither
    signing nor verifying accepts such bytes (mirror Go ``ErrAcceptanceRequesterEmpty``).
    """
    if requester_id == "":
        raise ValueError("acceptance names an empty requester: requester_id is empty")
    if requester_domain == "":
        raise ValueError("acceptance names an empty requester: requester_domain is empty")


def jcs_acceptance_payload(
    *,
    offer_sig: str,
    requester_id: str,
    requester_domain: str,
    idempotency_key: str,
) -> bytes:
    """Canonical acceptance bytes = JCS(protojson(AgentAcceptancePayload)).

    The same JCS(protojson(...)) canonicalization the offer signature uses. proto-JSON
    OMITS unpopulated fields, so every empty string field is absent from the object
    before JCS. The Go oracle gets that structurally from ``EmitUnpopulated=false``; this
    object is hand-built, so the omission is applied once over the whole record rather
    than per key. Only ``idempotency_key`` can still reach it empty, because the
    requester fields are refused first, but the filter tests for the empty STRING, which
    covers every member ``AgentAcceptancePayload`` has (the field-set guard in the Go
    suite pins that list), so a string field added to the message cannot arrive without
    its omission. A non-string field would need its own zero-value test.

    Fail-closed, with ``ValueError``, on an empty ``offer_sig`` (mirror Go
    CanonicalAcceptanceBytes): an empty anchor would let the acceptance float free of any
    concrete offer. Fail-closed the same way on an empty ``requester_id`` or
    ``requester_domain``: an acceptance must name the requester it binds.
    """
    return _acceptance_payload(
        offer_sig=offer_sig,
        requester_id=requester_id,
        requester_domain=requester_domain,
        idempotency_key=idempotency_key,
        requester_check=_require_named_requester,
    )


#: Refuses a requester an acceptance may not name, given its id and domain, by raising
#: ``ValueError``. The protocol's signer passes :func:`_require_named_requester`;
#: :mod:`fora_sdk.testing` passes one that admits an empty requester.
_RequesterCheck = Callable[[str, str], None]


def _acceptance_payload(
    *,
    offer_sig: str,
    requester_id: str,
    requester_domain: str,
    idempotency_key: str,
    requester_check: _RequesterCheck,
) -> bytes:
    """The canonical AgentAcceptancePayload bytes, refusing an unsigned offer and then
    whatever ``requester_check`` refuses. The one renderer both the protocol's signer and
    the test signers use."""
    if offer_sig == "":
        raise ValueError("cannot accept an unsigned offer (empty offer signature)")
    requester_check(requester_id, requester_domain)
    payload: dict[str, str] = {
        "offer_sig": offer_sig,
        "requester_id": requester_id,
        "requester_domain": requester_domain,
        "idempotency_key": idempotency_key,
    }
    return rfc8785.dumps({k: v for k, v in payload.items() if v != ""})


def _sign_payload(seed: bytes, payload: bytes) -> tuple[str, str]:
    """Sign canonical acceptance bytes; return ``(hex_signature, "EdDSA")``."""
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    return priv.sign(payload).hex(), ACCEPTANCE_SIGNATURE_ALGORITHM


#: The shape a hex-encoded signature may have. Checked BEFORE ``bytes.fromhex``, which
#: skips ASCII whitespace BETWEEN bytes — CPython has done so since 3.7 — and would read
#: ``"00 ff"`` as two bytes where Go's ``hex.DecodeString`` and the TypeScript decoder both
#: refuse it. The value is a peer's and carries no proto pattern constraint, so the three
#: languages have to agree on what is a signature and what is garbage.
_HEX = re.compile(r"\A(?:[0-9a-fA-F]{2})*\Z")


def _hex_bytes(value: str) -> bytes | None:
    """Decode a hex signature, or ``None`` when it is not one."""
    if not _HEX.match(value):
        return None
    return bytes.fromhex(value)


def sign_offer_acceptance_jcs(
    *,
    seed: bytes,
    offer_sig: str,
    requester_id: str,
    requester_domain: str,
    idempotency_key: str,
) -> tuple[str, str]:
    """Sign the JCS acceptance payload; return ``(hex_signature, "EdDSA")``.

    Raises ``ValueError``, signing nothing, on an empty offer signature or an empty
    requester id or domain.
    """
    payload = jcs_acceptance_payload(
        offer_sig=offer_sig,
        requester_id=requester_id,
        requester_domain=requester_domain,
        idempotency_key=idempotency_key,
    )
    return _sign_payload(seed, payload)


def verify_offer_acceptance_jcs(
    *,
    pubkey_b64: str,
    signature_hex: str,
    offer_sig: str,
    requester_id: str,
    requester_domain: str,
    idempotency_key: str,
) -> bool:
    """Verify a hex acceptance signature over the JCS payload with a std-base64 key.

    Raises ``ValueError`` when the payload names an empty requester (or an empty offer
    signature), even if the signature over those bytes would verify: such bytes are
    refused, never accepted.
    """
    payload = jcs_acceptance_payload(
        offer_sig=offer_sig,
        requester_id=requester_id,
        requester_domain=requester_domain,
        idempotency_key=idempotency_key,
    )
    signature = _hex_bytes(signature_hex)
    if signature is None:
        return False
    pub = base64.b64decode(pubkey_b64)
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(signature, payload)
    except (InvalidSignature, ValueError):
        return False
    return True


def jcs_request_acceptance_payload(
    *,
    items: list[tuple[str, str]],
    requester_id: str,
    requester_domain: str,
    idempotency_key: str,
) -> bytes:
    """Canonical bytes for the complete ordered execute-set acceptance.

    Raises ``ValueError`` on no items, an item with an empty offer signature or exchange,
    and an empty ``requester_id`` or ``requester_domain`` (see the offer acceptance).
    """
    return _request_acceptance_payload(
        items=items,
        requester_id=requester_id,
        requester_domain=requester_domain,
        idempotency_key=idempotency_key,
        requester_check=_require_named_requester,
    )


def _request_acceptance_payload(
    *,
    items: list[tuple[str, str]],
    requester_id: str,
    requester_domain: str,
    idempotency_key: str,
    requester_check: _RequesterCheck,
) -> bytes:
    """The canonical request-set bytes, refusing whatever ``requester_check`` refuses, then
    no items, then an item's empty offer signature or exchange. The one renderer both the
    protocol's signer and the test signers use."""
    requester_check(requester_id, requester_domain)
    if not items:
        raise ValueError("request acceptance requires at least one item")
    refs: list[dict[str, str]] = []
    for index, (offer_sig, exchange) in enumerate(items):
        if offer_sig == "":
            raise ValueError(f"request acceptance item {index} has an empty offer signature")
        if exchange == "":
            raise ValueError(f"request acceptance item {index} has an empty exchange")
        refs.append({"offer_sig": offer_sig, "exchange": exchange})
    payload: dict[str, object] = {
        "items": refs,
        "requester_id": requester_id,
        "requester_domain": requester_domain,
        "idempotency_key": idempotency_key,
    }
    return rfc8785.dumps({k: v for k, v in payload.items() if not isinstance(v, str) or v != ""})


def sign_request_acceptance_jcs(
    *,
    seed: bytes,
    items: list[tuple[str, str]],
    requester_id: str,
    requester_domain: str,
    idempotency_key: str,
) -> tuple[str, str]:
    """Sign the complete ordered request set; return ``(hex_signature, alg)``."""
    payload = jcs_request_acceptance_payload(
        items=items,
        requester_id=requester_id,
        requester_domain=requester_domain,
        idempotency_key=idempotency_key,
    )
    return _sign_payload(seed, payload)


def verify_request_acceptance_jcs(
    *,
    pubkey_b64: str,
    signature_hex: str,
    items: list[tuple[str, str]],
    requester_id: str,
    requester_domain: str,
    idempotency_key: str,
) -> bool:
    """Verify a complete ordered request-set acceptance.

    Returns ``False`` for a payload the canonical form refuses, including one that names an
    empty requester, even if the signature over those bytes would verify.
    """
    try:
        payload = jcs_request_acceptance_payload(
            items=items,
            requester_id=requester_id,
            requester_domain=requester_domain,
            idempotency_key=idempotency_key,
        )
    except ValueError:
        return False
    signature = _hex_bytes(signature_hex)
    if signature is None:
        return False
    try:
        pub = base64.b64decode(pubkey_b64)
        Ed25519PublicKey.from_public_bytes(pub).verify(signature, payload)
    except (InvalidSignature, ValueError):
        return False
    return True
