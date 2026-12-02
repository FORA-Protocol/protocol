"""Purchase-refusal parity (Python side): replay of the shared Go-oracle corpus.

Mirrors sdk/ts/tests/purchase-refusal.parity.test.ts; the Go emitter is
sdk/go/connect/gen_purchase_refusal_vectors_test.go.

Every row is one local refusal of a purchase verb, with a single fault: a missing or
unnamed requester, no signer, no offers, an item that carries no offer, an unsigned
offer, offers from two Exchanges on a direct purchase, an offer that names no Exchange
or a requester that is not the signer on a relayed one. Each row is driven through the
public ``execute`` of the Client or the BrokerClient, on both faces, and must be refused
before anything is sent, with the row's failure class and the row's reason token.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

import pytest
from conftest import GO_CONNECT_TESTDATA, load_json
from corpus_harness import cases, expected_outcome, outcome_of, own_result_applies
from test_client import _IDS, AGENT_SEED, FACES, REQUESTER, Face, Recorder, _config

from fora_sdk import RefusalError
from fora_sdk.client.errors import CallError
from fora_sdk.core import RejectedOffer, VerifiedOffer
from fora_sdk.signing_transport import SigningTransport

if TYPE_CHECKING:
    from fora_sdk.client import ClientConfig

_VECTORS: list[dict[str, Any]] = load_json(GO_CONNECT_TESTDATA / "purchase-refusal-vectors.json")[
    "vectors"
]
#: The item a refusal's message names, as the Go emitter reads it.
_ITEM_NAMED = re.compile(r"\bitem (\d+)\b")


def _row_config(row: dict[str, Any]) -> ClientConfig:
    """The client configuration a row states. The Signature-Agent belongs to the signer
    here, and a row without a signer states none."""
    signer = None
    if row["signer"]:
        signer = SigningTransport(
            signer_seed=AGENT_SEED, keyid="agent.v1", signature_agent=row["signature_agent"]
        )
    requester = None if row["requester"] is None else {**REQUESTER, **row["requester"]}
    return _config(requester=requester, signer=signer)


def _offers(row: dict[str, Any]) -> list[VerifiedOffer]:
    """Mint each item through the public escape; a null item is minted from no offer."""
    return [RejectedOffer(offer=item, reason="replay").unsafe() for item in row["offers"]]


def _call(face: Face, row: dict[str, Any], recorder: Recorder) -> Any:
    offers = _offers(row)
    if row["verb"] == "execute":
        return face.client(_row_config(row), recorder).execute(offers[0])
    if row["verb"] == "execute_batch":
        return face.client(_row_config(row), recorder).execute(offers)
    assert row["verb"] == "broker_execute", row["verb"]
    return face.broker(_row_config(row), recorder).execute(offers)


@pytest.mark.parametrize("face", FACES, ids=_IDS)
@pytest.mark.parametrize(("pointer", "row"), cases("purchase-refusal", _VECTORS))
def test_purchase_refusal_row(face: Face, pointer: str, row: dict[str, Any]) -> None:
    assert row["signer"] or row["signature_agent"] == "", "a row without a signer states no agent"
    recorder = Recorder({})

    with pytest.raises(CallError) as caught:
        face.run(_call(face, row, recorder))

    err = caught.value
    assert recorder.seen == [], "a server was contacted; the refusal must be local"
    assert isinstance(err.cause, RefusalError), err
    assert outcome_of(False, err.cause.reason) == expected_outcome(pointer, row["outcome"])
    if own_result_applies(pointer):
        assert err.kind.value == row["kind"]
        named = _ITEM_NAMED.search(str(err.cause))
        assert (None if named is None else int(named.group(1))) == row["item"]
