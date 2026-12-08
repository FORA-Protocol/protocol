"""The rows of the two acceptance corpora, as the inputs the SDK's acceptance faces take."""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING, Any

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .origin import ed25519_verifies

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


def assert_recorded_signature_verifies(row: Mapping[str, Any]) -> None:
    """The row's recorded signature verifies over its recorded bytes, so a refusal of them
    is a refusal of the requester alone."""
    assert ed25519_verifies(
        base64.b64decode(str(row["pubkey_b64"])),
        bytes.fromhex(str(row["signature_hex"])),
        str(row["canonical_jcs"]).encode(),
    )


def acceptance_payload_any_requester(**fields: str) -> bytes:
    """The canonical bytes of an offer acceptance with any requester, an empty one included:
    what the SDK's signer refuses to render. Built here from RFC 8785 alone, so the SDK
    carries no way to skip its refusal."""
    return rfc8785.dumps({k: v for k, v in fields.items() if v != ""})


def request_acceptance_payload_any_requester(
    *, items: list[tuple[str, str]], **fields: str
) -> bytes:
    """The canonical bytes of a request acceptance with any requester, as above."""
    refs = [{"offer_sig": offer_sig, "exchange": exchange} for offer_sig, exchange in items]
    return rfc8785.dumps({"items": refs, **{k: v for k, v in fields.items() if v != ""}})


def sign_any_requester(seed: bytes, payload: bytes) -> tuple[str, str]:
    """Sign canonical acceptance bytes; return ``(hex_signature, "EdDSA")``."""
    return Ed25519PrivateKey.from_private_bytes(seed).sign(payload).hex(), "EdDSA"
