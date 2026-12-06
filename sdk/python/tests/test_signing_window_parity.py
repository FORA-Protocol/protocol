"""Signing-window parity: replay sdk/go/core/testdata/signing-window-vectors.json.

Each row names a window kind, its TTL and a sequence of clock readings in unix
milliseconds. Every reading is one request through ``SigningTransport.sign_outbound``
with the clock set to that reading, and the row records, per request, the ``created``
and ``expires`` the Go signing transport stamped. The row's ``outcome`` is ``accepted``
when every request is signed, and ``refused:<token>`` when the window is one the signer
refuses, so every request is refused and sends nothing (its ``expected`` entries are
empty). The window kinds
map to ``clock_window``, ``monotonic_window`` and, for ``default``, a transport given
only ``now``, which builds its own window with the default TTL.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import pytest
from harness.corpus import ACCEPTED, GO_CORE_TESTDATA, load_json, refusal_outcome
from harness.exchange import EXCHANGE_HOST

from fora_sdk.wba import MAX_SIGNATURE_LIFETIME, SignatureLifetimeError
from fora_sdk.window import clock_window, monotonic_window

if TYPE_CHECKING:
    from harness.agent import Agent
    from harness.clocks import Clock

    from fora_sdk.signing_transport import SigningTransport

_CORPUS: dict[str, Any] = load_json(GO_CORE_TESTDATA / "signing-window-vectors.json")
_VECTORS: list[dict[str, Any]] = _CORPUS["vectors"]

_URL = f"https://{EXCHANGE_HOST}/fora.exchange.v1.ExchangeService/DiscoverResources"
_BODY = b'{"test":true}'
_CREATED_EXPIRES = re.compile(r";created=(\d+);expires=(\d+)")


def _transport(vector: dict[str, Any], clock: Clock, agent: Agent) -> SigningTransport:
    kwargs: dict[str, Any] = {}

    def seconds() -> float:
        return clock.now().timestamp()

    kind, ttl = vector["window"], vector["ttl_sec"]
    if kind == "clock":
        kwargs["window"] = clock_window(seconds, ttl)
    elif kind == "monotonic":
        kwargs["window"] = monotonic_window(seconds, ttl)
    elif kind == "default":
        assert ttl == MAX_SIGNATURE_LIFETIME, "a default row records the default TTL"
        kwargs["now"] = seconds
    else:
        pytest.fail(f"unknown window kind {kind!r}")
    return agent.signer(**kwargs)


def test_the_corpus_limit_is_this_sdks_limit() -> None:
    assert _CORPUS["max_signature_lifetime_sec"] == MAX_SIGNATURE_LIFETIME


@pytest.mark.parametrize("vector", _VECTORS, ids=[v["name"] for v in _VECTORS])
def test_signing_window_vector(vector: dict[str, Any], clock: Clock, agent: Agent) -> None:
    transport = _transport(vector, clock, agent)
    for i, (ms, want) in enumerate(zip(vector["clock_ms"], vector["expected"], strict=True)):
        clock.set(datetime.fromtimestamp(ms / 1000, UTC))
        if vector["outcome"] != ACCEPTED:
            assert want == {}
            with pytest.raises(SignatureLifetimeError) as caught:
                transport.sign_outbound(method="POST", url=_URL, body=_BODY, authorization="")
            assert refusal_outcome(caught.value) == vector["outcome"]
            continue
        headers = transport.sign_outbound(
            method="POST", url=_URL, body=_BODY, authorization=""
        ).headers
        m = _CREATED_EXPIRES.search(headers["signature-input"])
        assert m is not None, headers["signature-input"]
        got = (int(m.group(1)), int(m.group(2)))
        assert got == (want["created"], want["expires"]), f"request {i} at {ms} ms"
