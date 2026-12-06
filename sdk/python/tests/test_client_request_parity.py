"""Client-request parity (Python side) — replay of the shared Go-oracle corpus.

Mirrors the sdk/ts sibling sdk/ts/tests/client-request.parity.test.ts and the Go leg
sdk/go/connect/client_request_corpus_test.go.

"The same verbs, with the same names" is the whole claim the three clients make to each
other, and neither half of it is visible from the exported surface the parity map
compares. A client can export ``report_usage`` and address the wrong RPC — a Connect unary
path is ``/<fully-qualified service>/<method>``, so a different method name reaches a
different endpoint, or none. And it can overwrite an idempotency key the caller supplied,
which turns each of their retries into a second report; the key identifies the ACTION, not
the attempt.

The body's BYTES are deliberately not pinned. Go serializes through protojson and this
client builds the object directly, so the same message legitimately renders differently.
What the corpus records is the envelope PROJECTION, which is the part that is a decision
rather than an encoding.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.corpus import ACCEPTED, GO_CONNECT_TESTDATA, load_json
from harness.exchange import EXCHANGE_HOST, signed_offer, verified_offer
from harness.verbs import sample_push, verb_answer

from fora_sdk.idempotency import validate_idempotency_key

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.answers import Request
    from harness.clients import ClientFactory
    from harness.faces import Face
    from harness.peers import Peer

    from fora_sdk.core import VerifiedOffer

_VECTORS = load_json(GO_CONNECT_TESTDATA / "client-request-vectors.json")["vectors"]

#: The one key the corpus records verbatim; a minted key is fresh per call.
_PINNED = "idem-pinned-1"


def _verified_offer(peer: Peer, offer_id: str = "offer-good") -> VerifiedOffer:
    """An offer of the peer's Exchange, the one a routed verb sends to."""
    return verified_offer(*signed_offer(peer.host, offer_id))


def _caller_members(name: str, message: dict[str, Any]) -> dict[str, Any]:
    """``message`` with the member a vector named ``*_caller_ver_wins`` or
    ``*_caller_key_wins`` has the caller supply."""
    if name.endswith("_caller_ver_wins"):
        message["ver"] = "9.9"
    if name.endswith("_caller_key_wins"):
        message["idempotency_key"] = _PINNED
    return message


def _dispute(peer: Peer) -> dict[str, Any]:
    return {
        "exchange": peer.host,
        "transaction_id": "t-1",
        "report_id": "r-1",
        "reason": "DISPUTE_REASON_DELIVERY_FAILED",
    }


def _catalog() -> dict[str, Any]:
    return {"exchange": EXCHANGE_HOST, "tenant_id": "tenant-1"}


#: How each verb of the corpus is called, from the client factory, the peer and
#: the vector's name. A verb routed by its request's ``exchange`` names the peer's host, so
#: the endpoint the client resolves is on the host the message names.
_DRIVERS: dict[str, Callable[[ClientFactory, Peer, str], Any]] = {
    "discover": lambda client, peer, name: client(peer, role="account").discover(
        _caller_members(name, {"exchange": EXCHANGE_HOST})
    ),
    "reportUsage": lambda client, peer, name: client(peer, role="account").report_usage(
        _caller_members(name, {"exchange": peer.host, "transaction_id": "t-1"})
    ),
    "dispute": lambda client, peer, _name: client(peer, role="account").dispute(
        _dispute(peer), idempotency_key=_PINNED
    ),
    "register": lambda client, peer, name: client(peer, role="account").register(
        _caller_members(name, {"exchange": peer.host})
    ),
    "getAccountStatus": lambda client, peer, _name: client(peer, role="account").get_account_status(
        {"exchange": peer.host}
    ),
    "execute": lambda client, peer, _name: client(peer, role="account").execute(
        _verified_offer(peer), idempotency_key=_PINNED
    ),
    "resolve": lambda client, peer, _name: client(peer, role="broker").resolve({}),
    "brokerExecute": lambda client, peer, _name: client(peer, role="broker").execute(
        [_verified_offer(peer)], idempotency_key=_PINNED
    ),
    "pushResources": lambda client, peer, name: client(peer, role="catalog").push_resources(
        _caller_members(name, sample_push())
    ),
    "removeResources": lambda client, peer, _name: client(peer, role="catalog").remove_resources(
        {**_catalog(), "paths": ["/x"]}
    ),
    "refreshCatalog": lambda client, peer, _name: client(peer, role="catalog").refresh_catalog(
        _catalog()
    ),
}


def _call(face: Face, client: ClientFactory, peer: Peer, vector: dict[str, Any]) -> Request:
    """Run the verb a vector names on ``face`` and return what the peer received."""
    driver = _DRIVERS.get(vector["verb"])
    if driver is None:  # pragma: no cover - a vector this replay does not know how to drive
        pytest.fail(f"no Python driver for vector {vector['name']!r}")
    peer.answer(Answer.json(verb_answer()))
    face.run(driver(client, peer, vector["name"]))
    return peer.requests[0]


def test_client_request_vector_set_nonempty() -> None:
    assert len(_VECTORS) > 0


def test_one_verb_addresses_one_rpc() -> None:
    """The ``verb`` column, which is the whole claim the three clients make to each other.

    "The same verbs, with the same names" only means something if a verb names ONE RPC. A
    client can export ``report_usage`` and address DisputeTransaction; the per-vector path
    assertion below cannot see that, because it compares each vector to its own recorded
    path. Grouping by verb is what catches one verb reaching two methods.
    """
    paths: dict[str, set[str]] = {}
    for vector in _VECTORS:
        paths.setdefault(vector["verb"], set()).add(vector["path"])
    ambiguous = {verb: sorted(p) for verb, p in paths.items() if len(p) > 1}
    assert not ambiguous, f"a verb addressing more than one RPC: {ambiguous}"


@pytest.mark.parametrize("vector", _VECTORS, ids=[v["name"] for v in _VECTORS])
def test_the_verb_addresses_the_same_rpc_and_stamps_the_same_envelope(
    face: Face, peer: Peer, client: ClientFactory, vector: dict[str, Any]
) -> None:
    request = _call(face, client, peer, vector)
    body = request.json()

    # A different method name reaches a different RPC, or none.
    assert request.path == vector["path"]
    assert body.get("ver") == vector["ver"]
    assert (body.get("requester") or {}).get("id", "") == vector["requester_id"]

    key = body.get("idempotency_key", "")
    if vector["key_minted"]:
        # A minted key's VALUE is fresh per call and so is not recorded; what the corpus
        # pins is that one was minted, and it must be a key the protocol accepts.
        assert key, "no idempotency key was minted"
        validate_idempotency_key(key)
        return
    assert key == vector["idempotency_key"], (
        "the caller's own idempotency key was not carried; discarding it turns each of "
        "their retries into a second action"
    )
    assert vector["outcome"] == ACCEPTED
