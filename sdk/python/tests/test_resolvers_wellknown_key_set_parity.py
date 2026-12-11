"""Replays wellknown-key-set-vectors.json: which key ``WellKnownKeyResolver`` hands out
for a row's ``kid`` when the JWK Set at its URL lists the row's ``keys``, one of which
has a fault (a point of low order, or an ``x`` of the wrong length), or whose ``keys`` is
not an array.

Each key is decided on its own, so a valid key beside a faulty one resolves, and a set
with no usable key under ``kid`` resolves to no key, ``None``, as an empty set does. A set
whose ``keys`` is a key rather than an array is not a key set, and the read is refused as
``document_unavailable``. Each
row serves the set from a peer and resolves through the public resolver, trusting the
run's test CA, and compares the key it hands out (``resolved``, its ``x``, empty for
none) and the outcome.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.corpus import (
    GO_RESOLVERS_TESTDATA,
    call_outcome,
    cases,
    expected_outcome,
    load_json,
)
from harness.origin import JWKS_PATH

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
    origin.jwks({"keys": row["keys"]})
    resolver = WellKnownKeyResolver(origin.url_for(JWKS_PATH), verify=origin.trust)
    outcome, got, failure = call_outcome(lambda: resolver.resolve(row["kid"]))
    assert outcome == expected_outcome(pointer, row["outcome"]), f"{pointer}: {failure!r}"
    if failure is None:
        assert (b64url_nopad(got) if got is not None else "") == row["resolved"], pointer
