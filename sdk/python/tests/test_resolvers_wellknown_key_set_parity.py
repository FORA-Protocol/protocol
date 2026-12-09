"""Replays wellknown-key-set-vectors.json: which key ``WellKnownKeyResolver`` hands out
for a row's ``kid`` when the JWK Set at its URL lists the row's ``keys``, one of which
has a fault (a point of low order, or an ``x`` of the wrong length).

Each key is decided on its own, so a valid key beside a faulty one resolves, and a set
with no usable key under ``kid`` resolves to no key, ``None``, as an empty set does. Each
row serves the set from a peer and resolves through the public resolver, trusting the
run's test CA, and compares the key it hands out (``resolved``, its ``x``, empty for
none) and the outcome.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.corpus import GO_RESOLVERS_TESTDATA, cases, expected_outcome, load_json, outcome_of
from harness.origin import JWKS_PATH, jwks

from fora_sdk import refusal_reason
from fora_sdk.b64 import b64url_nopad
from fora_sdk.resolvers import WellKnownKeyResolver

if TYPE_CHECKING:
    from harness.origin import Origin

_CORPUS = load_json(GO_RESOLVERS_TESTDATA / "wellknown-key-set-vectors.json")


def test_wellknown_key_set_corpus_nonempty() -> None:
    assert len(_CORPUS["vectors"]) > 0


@pytest.mark.parametrize(("pointer", "row"), cases("wellknown-key-set", _CORPUS["vectors"]))
def test_the_resolver_decides_each_key_of_the_set_on_its_own(
    pointer: str, row: dict[str, Any], origin: Origin
) -> None:
    origin.jwks(jwks(row["keys"]))
    resolver = WellKnownKeyResolver(origin.url_for(JWKS_PATH), verify=origin.trust)
    got: bytes | None = None
    failure: BaseException | None = None
    try:
        got = resolver.resolve(row["kid"])
    except Exception as raised:  # the refusal is classified, not handled
        failure = raised
    outcome = outcome_of(failure is None, refusal_reason(failure))
    assert outcome == expected_outcome(pointer, row["outcome"]), f"{pointer}: {failure!r}"
    if failure is None:
        assert (b64url_nopad(got) if got is not None else "") == row["resolved"], pointer
