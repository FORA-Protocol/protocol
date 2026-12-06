"""The server faces' replay check and the limits no option relaxes.

Replay: both faces require a store and tell it to keep a nonce until its signature
expires. Limits: a signature's lifetime is at most 24 hours, a request carries at most
8 signatures unless the verifier publishes another budget, and each option only tightens.
The rows are the Go oracle's, replayed through the public faces.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

import pytest
from harness.corpus import GO_TESTDATA, load_json, row_named
from harness.replay import (
    MemoryReplayStore,
    hop_resolver,
    vector_headers,
    vector_resolver,
)

from fora_sdk import HttpRequest
from fora_sdk.server_verify import (
    MultisigVerdict,
    verify_multisig_request_server,
    verify_request_server,
)

if TYPE_CHECKING:
    from fora_sdk.httpsig import VerifiedRequest

_NEG = load_json(GO_TESTDATA / "verify-request-neg-vectors.json")["vectors"]
_ACCEPT = load_json(GO_TESTDATA / "verify-request-accept-vectors.json")["vectors"]
_CHAINS = load_json(GO_TESTDATA / "multisig-chain-vectors.json")["vectors"]
_EXPIRES = re.compile(r";expires=(\d+);")
_DAY = 24 * 60 * 60
#: Values a caller may pass as a lifetime limit that name no tightening.
_NO_LIMIT = [0, -1, 10**9, float("inf"), float("nan"), None]


def _request(row: dict[str, Any]) -> HttpRequest:
    return HttpRequest(
        method=str(row["method"]),
        url=str(row["url"]),
        body=bytes.fromhex(str(row["body_hex"])),
        headers=vector_headers(row),
    )


def _single(row: dict[str, Any], store: Any = None, **options: Any) -> VerifiedRequest:
    return verify_request_server(
        _request(row),
        resolver=vector_resolver(row),
        replay_store=MemoryReplayStore() if store is None else store,
        now=int(row["now"]),
        **options,
    )


def _chain(row: dict[str, Any], store: Any = None, **options: Any) -> MultisigVerdict:
    kwargs: dict[str, Any] = {
        "resolver": hop_resolver(row),
        "replay_store": MemoryReplayStore() if store is None else store,
        "now": (int(row["created"]) + int(row["expires"])) // 2,
        "max_signatures": int(row["max_signatures"]),
        **options,
    }
    return verify_multisig_request_server(_request(row), **kwargs)


# --- the replay store -----------------------------------------------------------------


@pytest.mark.parametrize("face", [verify_request_server, verify_multisig_request_server])
@pytest.mark.parametrize(
    ("given", "message"),
    [({}, "replay_store"), ({"replay_store": object()}, "a replay store is required")],
    ids=["omitted", "not-a-store"],
)
def test_a_server_face_without_a_store_raises_before_it_reads_the_request(
    face: Any, given: dict[str, Any], message: str
) -> None:
    arguments: dict[str, Any] = {"resolver": vector_resolver({}), "now": 0, **given}
    with pytest.raises(TypeError, match=message):
        face(HttpRequest(method="POST", url="https://x.example/", body=b""), **arguments)


def _expiry(row: dict[str, Any]) -> int:
    found = _EXPIRES.search(str(row["signature_input"]))
    assert found is not None
    return int(found.group(1))


def test_the_single_face_tells_the_store_to_keep_a_nonce_until_its_signature_expires() -> None:
    row = row_named(_NEG, "neg_replay")
    store = MemoryReplayStore()

    assert _single(row, store).valid is True
    # Until the last second the signature verifies, inclusive: expires - now, plus one.
    assert list(store.seen.values()) == [_expiry(row) - int(row["now"]) + 1]
    assert _expiry(row) - int(row["now"]) + 1 != 300


def test_a_signature_at_its_last_second_is_kept_one_second() -> None:
    row = row_named(_NEG, "neg_replay")
    store = MemoryReplayStore()
    row = {**row, "now": _expiry(row)}

    assert _single(row, store).valid is True
    assert list(store.seen.values()) == [1]


def test_a_replayed_single_signature_is_refused_as_replay() -> None:
    row = row_named(_NEG, "neg_replay")
    store = MemoryReplayStore()

    assert _single(row, store).valid is True
    again = _single(row, store)
    assert (again.valid, again.reason) == (False, "replay")


def test_the_multisig_face_tells_the_store_each_signatures_lifetime() -> None:
    row = row_named(_CHAINS, "positive_covering_two_origin_form")
    store = MemoryReplayStore()

    verdict = _chain(row, store)

    assert verdict.valid is True, verdict.reason
    now = (int(row["created"]) + int(row["expires"])) // 2
    assert list(store.seen.values()) == [int(row["expires"]) - now + 1] * 2


def test_a_replayed_multisig_request_is_refused_as_replay() -> None:
    row = row_named(_CHAINS, "positive_covering_two_origin_form")
    store = MemoryReplayStore()

    assert _chain(row, store).valid is True
    again = _chain(row, store)
    assert (again.valid, again.reason) == (False, "replay")


def test_a_multisig_request_with_one_known_signature_is_refused_and_records_none() -> None:
    row = row_named(_CHAINS, "positive_covering_two_origin_form")
    first = MemoryReplayStore()
    assert _chain(row, first).valid is True
    nonces = list(first.seen)
    # Only the second signature's nonce is held: the request is refused as a replay, and the
    # first signature's nonce is not recorded by a request that was refused.
    held = MemoryReplayStore()
    held.seen_or_add(nonces[1], 60)

    verdict = _chain(row, held)

    assert (verdict.valid, verdict.reason) == (False, "replay")
    assert list(held.seen) == [nonces[1]]


def test_a_multisig_request_refused_for_its_signature_records_no_nonce() -> None:
    row = row_named(_CHAINS, "tampered_first_independent")
    store = MemoryReplayStore()

    verdict = _chain(row, store)

    assert (verdict.valid, verdict.reason) == (False, "signature")
    assert store.seen == {}


# --- the limits no option relaxes -------------------------------------------------------


@pytest.mark.parametrize("age", _NO_LIMIT)
def test_a_window_over_24_hours_is_refused_whatever_limit_is_asked_for(age: Any) -> None:
    single = row_named(_NEG, "neg_lifetime_over_ceiling")
    assert _expiry(single) - 1_700_000_000 == _DAY + 1
    refused = _single(single, max_signature_age=age)
    assert (refused.valid, refused.reason) == (False, "signature")

    chain = row_named(_CHAINS, "lifetime_over_ceiling")
    refused_chain = _chain(chain, max_signature_age=age)
    assert (refused_chain.valid, refused_chain.reason) == (False, "signature")
    assert _chain(row_named(_CHAINS, "lifetime_at_ceiling"), max_signature_age=age).valid is True


@pytest.mark.parametrize("age", _NO_LIMIT)
def test_a_window_of_exactly_24_hours_verifies_when_no_tighter_limit_is_asked_for(age: Any) -> None:
    row = row_named(_ACCEPT, "accept_lifetime_at_ceiling")
    assert _expiry(row) - 1_700_000_000 == _DAY
    assert _single(row, max_signature_age=age).valid is True


def test_a_limit_below_the_window_tightens_it() -> None:
    row = row_named(_ACCEPT, "accept_lifetime_at_ceiling")

    assert _single(row, max_signature_age=_DAY).valid is True
    tighter = _single(row, max_signature_age=_DAY - 1)
    assert (tighter.valid, tighter.reason) == (False, "signature")


@pytest.mark.parametrize("budget", [0, -1, -100])
def test_a_request_over_the_default_budget_of_eight_is_refused_before_any_signature(
    budget: int,
) -> None:
    row = row_named(_CHAINS, "default_budget_nine")
    resolver = hop_resolver(row)

    verdict = verify_multisig_request_server(
        _request(row),
        resolver=resolver,
        replay_store=MemoryReplayStore(),
        now=1_700_000_100,
        max_signatures=budget,
    )

    assert (verdict.valid, verdict.reason) == (False, "hop_budget")
    assert resolver.calls == [], "a key was resolved before the budget was checked"


def test_eight_signatures_fit_the_default_budget_and_a_published_budget_is_the_budget() -> None:
    assert _chain(row_named(_CHAINS, "default_budget_eight")).valid is True

    nine = _chain(row_named(_CHAINS, "default_budget_nine"), max_signatures=9)

    assert nine.valid is True, nine.reason
