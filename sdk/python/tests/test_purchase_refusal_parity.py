"""Purchase-refusal parity (Python side): replay of the shared Go-oracle corpus.

Mirrors sdk/ts/tests/purchase-refusal.parity.test.ts; the Go emitter is
sdk/go/connect/gen_purchase_refusal_vectors_test.go.

Every row is one local refusal of a purchase verb, with a single fault (one row has two, to
pin a dependency): a missing or unnamed requester, no signer, no Signature-Agent or one
that names no usable host, no offers, an item that carries no offer, an unsigned offer,
offers from two Exchanges on a direct purchase, an offer that names no Exchange or a
requester that is not the signer on a relayed one. Each row is driven through the public
``execute`` of the Client or the BrokerClient, on both faces, and must be refused before
anything is sent, with the row's reason token, failure class and the item its message
names, and with its ``RefusalError`` as both the error's ``cause`` and its ``__cause__``.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

import pytest
from harness.corpus import (
    GO_CONNECT_TESTDATA,
    cases,
    expected_outcome,
    load_json,
    outcome_of,
    own_result_applies,
)
from harness.exchange import signed_offer, verified_offer

from fora_sdk import RefusalError
from fora_sdk.client.errors import CallError

if TYPE_CHECKING:
    from harness.agent import Agent
    from harness.clients import ClientFactory
    from harness.faces import Face
    from harness.peers import Peer

    from fora_sdk.core import VerifiedOffer

_VECTORS: list[dict[str, Any]] = load_json(GO_CONNECT_TESTDATA / "purchase-refusal-vectors.json")[
    "vectors"
]
#: The item a refusal's message names, as the Go emitter reads it.
_ITEM_NAMED = re.compile(r"\bitem (\d+)\b")


def _row_config(row: dict[str, Any], agent: Agent) -> dict[str, Any]:
    """The client configuration a row states. The Signature-Agent belongs to the signer
    here, so a row without a signer configures none: its only fault is the missing signer."""
    signer = agent.signer(row["signature_agent"]) if row["signer"] else None
    requester = None if row["requester"] is None else {**agent.requester, **row["requester"]}
    return {"requester": requester, "signer": signer}


def _offers(row: dict[str, Any]) -> list[VerifiedOffer | None]:
    """Mint each item through a Verifier: the offer of its exchange, signed by a key the
    Verifier resolves for that exchange. A null item is no offer at all, which the client
    refuses as the Go client refuses a VerifiedOffer that carries none."""
    return [
        None
        if item is None
        else verified_offer(*signed_offer(item.get("exchange", ""), item["offer_id"]))
        for item in row["offers"]
    ]


def _call(row: dict[str, Any], agent: Agent, peer: Peer, client: ClientFactory) -> Any:
    offers = _offers(row)
    role = "broker" if row["verb"] == "broker_execute" else "agent"
    assert row["verb"] in {"execute", "execute_batch", "broker_execute"}, row["verb"]
    made = client(peer, role=role, **_row_config(row, agent))
    return made.execute(offers[0] if row["verb"] == "execute" else offers)


def _outcome_of_call(
    face: Face, row: dict[str, Any], agent: Agent, peer: Peer, client: ClientFactory
) -> tuple[str, Exception | None]:
    """What the call ended in (accepted, or refused with the token its RefusalError carries,
    "refused:" when it raised anything else), and the error it raised."""
    try:
        face.run(_call(row, agent, peer, client))
    except Exception as err:  # any failure is an outcome an expected-failure entry may record
        cause = err.cause if isinstance(err, CallError) else None
        return outcome_of(False, cause.reason if isinstance(cause, RefusalError) else None), err
    return outcome_of(True, None), None


@pytest.mark.parametrize(("pointer", "row"), cases("purchase-refusal", _VECTORS))
def test_purchase_refusal_row(
    face: Face, pointer: str, row: dict[str, Any], agent: Agent, peer: Peer, client: ClientFactory
) -> None:
    outcome, err = _outcome_of_call(face, row, agent, peer, client)

    assert outcome == expected_outcome(pointer, row["outcome"])
    if own_result_applies(pointer):
        assert isinstance(err, CallError) and isinstance(err.cause, RefusalError), err
        assert err.__cause__ is err.cause, "the traceback skips the refusal"
        assert peer.requests == [], "a server was contacted; the refusal must be local"
        assert err.kind.value == row["kind"]
        named = _ITEM_NAMED.search(str(err.cause))
        assert (None if named is None else int(named.group(1))) == row["item"]
        if row["outcome"] == "refused:signature_agent_not_origin":
            assert err.cause.__cause__ is not None, "the refusal lost the parse error behind it"
