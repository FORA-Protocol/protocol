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

import copy
import json
from typing import TYPE_CHECKING, Any

import pytest
from harness.client import (
    FACE_IDS,
    FACES,
    ApiSubdomain,
    Face,
    FixedRequirements,
    Recorder,
    agent_config,
    signed_offer,
    verified_offer,
)
from harness.corpus import GO_CONNECT_TESTDATA, load_json

from fora_sdk.idempotency import validate_idempotency_key

if TYPE_CHECKING:
    from collections.abc import Callable

    import httpx

    from fora_sdk.client import ClientConfig
    from fora_sdk.core import VerifiedOffer

_VECTORS = load_json(GO_CONNECT_TESTDATA / "client-request-vectors.json")["vectors"]

_ISSUER = "issuer.test"
#: The one key the corpus records verbatim; a minted key is fresh per call.
_PINNED = "idem-pinned-1"


def _config() -> ClientConfig:
    return agent_config(
        endpoint_resolver=ApiSubdomain(),
        # Register reads an Exchange's published requirements before it signs. What this
        # corpus records is the path and the envelope, so the read is stubbed to an
        # Exchange that publishes neither a digest nor a schema — the ordinary
        # pass-through case. Inert for every other verb.
        registration_requirements=FixedRequirements(),
    )


def _verified_offer() -> VerifiedOffer:
    return verified_offer(*signed_offer("exchange.test", "offer-good"))


def _caller_members(name: str, message: dict[str, Any]) -> dict[str, Any]:
    """``message`` with the member a vector named ``*_caller_ver_wins`` or
    ``*_caller_key_wins`` has the caller supply."""
    if name.endswith("_caller_ver_wins"):
        message["ver"] = "9.9"
    if name.endswith("_caller_key_wins"):
        message["idempotency_key"] = _PINNED
    return message


_PUSH: dict[str, Any] = {
    "exchange": "exchange.test",
    "tenant_id": "tenant-1",
    "entries": [
        {
            "domain": "publisher.test",
            "path": "/x",
            "terms": [
                {
                    "semantics": "TERM_SEMANTICS_ENUMERATED",
                    "pricing": {"model": "PRICING_MODEL_FREE", "rate": "0"},
                }
            ],
        }
    ],
}
_DISPUTE = {
    "exchange": _ISSUER,
    "transaction_id": "t-1",
    "report_id": "r-1",
    "reason": "DISPUTE_REASON_DELIVERY_FAILED",
}
_CATALOG = {"exchange": "exchange.test", "tenant_id": "tenant-1"}

#: How each verb of the corpus is called, from the face, the config, the recorder and
#: the vector's name.
_DRIVERS: dict[str, Callable[[Face, ClientConfig, Recorder, str], Any]] = {
    "discover": lambda face, config, rec, name: face.client(config, rec).discover(
        _caller_members(name, {"exchange": "exchange.test"})
    ),
    "reportUsage": lambda face, config, rec, name: face.client(config, rec).report_usage(
        _caller_members(name, {"exchange": _ISSUER, "transaction_id": "t-1"})
    ),
    "dispute": lambda face, config, rec, _name: face.client(config, rec).dispute(
        dict(_DISPUTE), idempotency_key=_PINNED
    ),
    "register": lambda face, config, rec, name: face.client(config, rec).register(
        _caller_members(name, {"exchange": _ISSUER})
    ),
    "getAccountStatus": lambda face, config, rec, _name: face.client(
        config, rec
    ).get_account_status({"exchange": _ISSUER}),
    "execute": lambda face, config, rec, _name: face.client(config, rec).execute(
        _verified_offer(), idempotency_key=_PINNED
    ),
    "resolve": lambda face, config, rec, _name: face.build("BrokerClient", config, rec).resolve({}),
    "brokerExecute": lambda face, config, rec, _name: face.build(
        "BrokerClient", config, rec
    ).execute([_verified_offer()], idempotency_key=_PINNED),
    "pushResources": lambda face, config, rec, name: face.build(
        "CatalogClient", config, rec
    ).push_resources(_caller_members(name, copy.deepcopy(_PUSH))),
    "removeResources": lambda face, config, rec, _name: face.build(
        "CatalogClient", config, rec
    ).remove_resources({**_CATALOG, "paths": ["/x"]}),
    "refreshCatalog": lambda face, config, rec, _name: face.build(
        "CatalogClient", config, rec
    ).refresh_catalog(dict(_CATALOG)),
}


def _call(face: Face, vector: dict[str, Any]) -> httpx.Request:
    """Run the verb a vector names on ``face`` and return what went on the wire."""
    driver = _DRIVERS.get(vector["verb"])
    if driver is None:  # pragma: no cover - a vector this replay does not know how to drive
        pytest.fail(f"no Python driver for vector {vector['name']!r}")
    recorder = Recorder({"ver": "1.0", "exchange": "exchange.test"})
    face.run(driver(face, _config(), recorder, vector["name"]))
    return recorder.seen[0]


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


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
@pytest.mark.parametrize("vector", _VECTORS, ids=[v["name"] for v in _VECTORS])
def test_the_verb_addresses_the_same_rpc_and_stamps_the_same_envelope(
    face: Face, vector: dict[str, Any]
) -> None:
    request = _call(face, vector)
    body = json.loads(request.content)

    # A different method name reaches a different RPC, or none.
    assert request.url.path == vector["path"]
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
