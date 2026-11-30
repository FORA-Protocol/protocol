"""The rows of the two acceptance corpora, as the inputs the SDK's acceptance faces take."""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

if TYPE_CHECKING:
    from collections.abc import Mapping


def _requester(row: Mapping[str, Any]) -> dict[str, str]:
    return {
        "requester_id": str(row["requester_id"]),
        "requester_domain": str(row["requester_domain"]),
        "idempotency_key": str(row["idempotency_key"]),
    }


def offer_input(row: Mapping[str, Any]) -> dict[str, str]:
    """The offer-acceptance arguments a row of acceptance-vectors.json describes."""
    return {"offer_sig": str(row["offer_sig"]), **_requester(row)}


def request_input(row: Mapping[str, Any]) -> dict[str, Any]:
    """The request-acceptance arguments a row of request-acceptance-vectors.json describes."""
    items = [(str(item["offer_sig"]), str(item["exchange"])) for item in row["items"]]
    return {"items": items, **_requester(row)}


def ed25519_verifies(public: bytes, signature: bytes, message: bytes) -> bool:
    """Whether ``signature`` is the Ed25519 signature of ``message`` under the raw public
    key ``public``."""
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def assert_recorded_signature_verifies(row: Mapping[str, Any]) -> None:
    """The row's recorded signature verifies over its recorded bytes, so a refusal of them
    is a refusal of the requester alone."""
    assert ed25519_verifies(
        base64.b64decode(str(row["pubkey_b64"])),
        bytes.fromhex(str(row["signature_hex"])),
        str(row["canonical_jcs"]).encode(),
    )
