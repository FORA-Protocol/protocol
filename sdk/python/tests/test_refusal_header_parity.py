"""Replay of the refusal-header corpus (refusal-header-vectors.json), on both faces.

The corpus is the cross-language contract for which failures carry the header fields of
the answer that produced them: an answer of status 400 or above, on the RPC legs and the
delivery fetch, and never a redirect or a 2xx the client could not read. Each row serves its
own answer through the real client and checks what ``CallError.headers`` carries, the
status beside it, the failure's kind where the row records one, and the discovery hint a
caller parses from the two.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clients import discover_query
from harness.corpus import GO_CONNECT_TESTDATA, load_json, outcome_of

from fora_sdk import parse_discovery_hint
from fora_sdk.client import CallError

if TYPE_CHECKING:
    from harness.clients import ClientFactory
    from harness.faces import Face
    from harness.peers import Peer

_ROWS: list[dict[str, Any]] = load_json(GO_CONNECT_TESTDATA / "refusal-header-vectors.json")[
    "refusals"
]


def _failure(face: Face, peer: Peer, client: ClientFactory, row: dict[str, Any]) -> CallError:
    # An answer of exactly the row's status, content type, body and field lines.
    fields = [("content-type", row["content_type"])] + [
        (name, value) for name, value in row["headers"]
    ]
    peer.answer(Answer.bytes(row["body"].encode(), row["status"], fields))
    sdk = client(peer, strict=row["strict"])
    with pytest.raises(CallError) as caught:
        if row["leg"] == "rpc":
            face.run(sdk.discover(discover_query()))
        else:
            face.run(sdk.fetch(peer.url_for("/doc")))
    return caught.value


@pytest.mark.parametrize("row", _ROWS, ids=[r["name"] for r in _ROWS])
def test_a_failure_carries_what_the_corpus_records(
    face: Face, peer: Peer, client: ClientFactory, row: dict[str, Any]
) -> None:
    failure = _failure(face, peer, client, row)
    assert outcome_of(False, failure.reason_of()) == row["outcome"]

    if not row["carried"]:
        # The whole set, not only the row's names: a failure that carries nothing carries
        # nothing at all.
        assert dict(failure.headers) == {}
    else:
        assert failure.status == row["status"]
        for name, value in row["carried"].items():
            assert failure.headers[name] == value
            assert value not in str(failure)

    if row["kind"]:
        assert failure.kind.value == row["kind"]
    hint = parse_discovery_hint(failure.status or 0, failure.headers)
    assert {
        "content_rules": hint.content_rules or "",
        "content_rules_state": hint.content_rules_state,
        "exchange": hint.exchange or "",
        "exchange_state": hint.exchange_state,
    } == row["hint"]


def test_the_corpus_pins_both_outcomes_on_both_legs() -> None:
    seen = {(row["leg"], bool(row["carried"])) for row in _ROWS}
    assert seen == {("rpc", True), ("rpc", False), ("content", True), ("content", False)}
    # A strict row whose kind strict decoding decides, or no row needs the option.
    assert any(row["strict"] and row["kind"] == "malformed" for row in _ROWS)
    assert any(row["hint"]["exchange_state"] == "valid" for row in _ROWS)
