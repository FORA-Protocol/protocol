"""``CallError.headers``: the header fields of a refusal, and only of a refusal.

A peer's error answer says what it wants next in its header fields: a Web Bot Auth
verifier names the signature it requires in ``Accept-Signature``, a draining gateway sets
``Retry-After``, a delivery edge's 403 carries the discovery headers. ``headers`` carries
them for an answer of status 400 or above, on both legs and both faces. Every other
failure carries none: a local one, a transport one, a 2xx this client could not read, and a
refused redirect, whose ``Location`` names a URL the peer chose.

The constructor owns the rule, so every case below is the same rule seen from a different
site that builds the failure.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from harness.answers import Answer
from harness.clients import ClientFactory, discover_query
from harness.exchange import EXCHANGE_HOST
from harness.peers import unauthenticated
from wire.models import ResourceResponse

from fora_sdk import AcceptSignatureHeader, CallErrorFields, parse_discovery_hint
from fora_sdk.client import CallError, CallErrorKind
from fora_sdk.client._answer import decode
from fora_sdk.pop import POP_ACCEPT_SIGNATURE
from fora_sdk.wba import accept_signature
from fora_sdk.wire import ContentRulesHeader, ExchangeHeader, ProtocolVersion

if TYPE_CHECKING:
    from harness.faces import Face
    from harness.peers import Peer

_UNAUTHENTICATED = json.dumps(unauthenticated("the request is not signed")).encode()
_JSON = {"content-type": "application/json"}
#: A value no message carries by accident, so its absence from ``str(err)`` is evidence.
_PROBE = "probe-6c1f0e"


def _assert_not_rendered(err: CallError) -> None:
    for name, value in err.headers.items():
        assert value not in str(err), f"the message renders {name}: {err}"


# ---------------------------------------------------------------------------
# The rule, at the constructor
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status", [None, 200, 204, 302, 304, 399])
def test_no_error_status_carries_no_fields(status: int | None) -> None:
    err = CallError(
        CallErrorKind.REFUSED, "op", CallErrorFields(status=status, headers={"X-Probe": _PROBE})
    )

    assert dict(err.headers) == {}


@pytest.mark.parametrize("status", [400, 401, 403, 429, 503])
def test_an_error_status_carries_a_copy_of_its_fields(status: int) -> None:
    fields = {"X-Probe": _PROBE}
    err = CallError(CallErrorKind.REFUSED, "op", CallErrorFields(status=status, headers=fields))
    fields["X-Probe"] = "changed"

    assert err.headers["X-Probe"] == _PROBE
    # Read case-insensitively, as HTTP header fields are.
    assert err.headers["x-probe"] == _PROBE


def test_a_field_sent_on_two_lines_reads_as_one_joined_value() -> None:
    lines = httpx.Headers([("X-Probe", f"{_PROBE}-first"), ("X-Probe", f"{_PROBE}-second")])
    err = CallError(CallErrorKind.REFUSED, "op", CallErrorFields(status=400, headers=lines))

    assert err.headers["X-Probe"] == f"{_PROBE}-first, {_PROBE}-second"


def test_no_fields_given_carries_none() -> None:
    assert dict(CallError(CallErrorKind.REFUSED, "op", CallErrorFields(status=401)).headers) == {}


def test_the_fields_are_never_rendered() -> None:
    err = CallError(
        CallErrorKind.REFUSED, "op", CallErrorFields(status=401, headers={"X-Probe": _PROBE})
    )

    _assert_not_rendered(err)
    assert _PROBE not in repr(err)


# ---------------------------------------------------------------------------
# Every site that builds a failure from an RPC answer, on both faces
# ---------------------------------------------------------------------------


def test_an_envelope_refusal_names_what_the_verifier_requires(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    peer.answer(
        Answer.bytes(_UNAUTHENTICATED, 401, {**_JSON, AcceptSignatureHeader: accept_signature()})
    )

    with pytest.raises(CallError) as caught:
        face.run(client(peer).discover(discover_query()))
    failure = caught.value

    assert failure.kind is CallErrorKind.REFUSED
    assert failure.status == 401
    assert failure.headers[AcceptSignatureHeader] == accept_signature()
    _assert_not_rendered(failure)


def test_a_draining_gateway_says_when_to_come_back(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    peer.answer(Answer.bytes(b"draining", 503, {"retry-after": "86400"}))

    with pytest.raises(CallError) as caught:
        face.run(client(peer).discover(discover_query()))
    failure = caught.value

    assert failure.kind is CallErrorKind.UNREACHABLE
    assert failure.status == 503
    assert failure.headers["Retry-After"] == "86400"


def test_a_strictly_refused_envelope_keeps_its_fields(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    envelope = json.dumps(unauthenticated("not signed", bogus=True)).encode()
    peer.answer(Answer.bytes(envelope, 401, {**_JSON, AcceptSignatureHeader: accept_signature()}))

    with pytest.raises(CallError) as caught:
        face.run(client(peer, strict=True).discover(discover_query()))
    failure = caught.value

    assert failure.kind is CallErrorKind.MALFORMED
    assert failure.code == "unauthenticated"
    assert failure.status == 401
    assert failure.headers[AcceptSignatureHeader] == accept_signature()


def _refused_discover(
    face: Face, peer: Peer, client: ClientFactory, answer: Answer, **config: Any
) -> CallError:
    """Answer the peer with ``answer``, discover, and return the refusal it raised."""
    peer.answer(answer)
    with pytest.raises(CallError) as caught:
        face.run(client(peer, **config).discover(discover_query()))
    return caught.value


def test_a_refusal_in_a_coding_it_was_not_asked_for_keeps_its_fields(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    failure = _refused_discover(
        face,
        peer,
        client,
        Answer.bytes(b"\x1f\x8b", 401, {"content-encoding": "gzip", "x-probe": _PROBE}),
    )

    assert failure.kind is CallErrorKind.MALFORMED
    assert failure.status == 401
    assert failure.headers["X-Probe"] == _PROBE


def test_a_refusal_past_the_read_cap_keeps_its_fields(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    failure = _refused_discover(
        face, peer, client, Answer.bytes(b"x" * 64, 401, {"x-probe": _PROBE}), max_rpc_read_bytes=8
    )

    assert failure.kind is CallErrorKind.TOO_LARGE
    assert failure.status == 401
    assert failure.headers["X-Probe"] == _PROBE


def test_a_refusal_nested_too_deep_keeps_its_fields(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    failure = _refused_discover(
        face, peer, client, Answer.bytes(b"[" * 40 + b"]" * 40, 400, {**_JSON, "x-probe": _PROBE})
    )

    assert failure.kind is CallErrorKind.MALFORMED
    assert failure.status == 400
    assert failure.headers["X-Probe"] == _PROBE


def test_a_refused_redirect_carries_no_fields(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    peer.answer(
        Answer.bytes(
            b"",
            302,
            {"location": f"https://elsewhere.test/next?token={_PROBE}", "x-probe": _PROBE},
        )
    )

    with pytest.raises(CallError) as caught:
        face.run(client(peer).discover(discover_query()))
    failure = caught.value

    assert failure.kind is CallErrorKind.UNREACHABLE
    assert failure.status == 302
    assert dict(failure.headers) == {}


def test_a_2xx_that_is_not_json_carries_no_fields(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    peer.answer(Answer.bytes(b"<html></html>", 200, {"x-probe": _PROBE}))

    with pytest.raises(CallError) as caught:
        face.run(client(peer).discover(discover_query()))
    failure = caught.value

    assert failure.kind is CallErrorKind.MALFORMED
    assert dict(failure.headers) == {}


def test_a_strictly_refused_success_carries_no_fields(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    body = json.dumps({"ver": ProtocolVersion, "bogus": 1}).encode()
    peer.answer(Answer.bytes(body, 200, {**_JSON, "x-probe": _PROBE}))

    with pytest.raises(CallError) as caught:
        face.run(client(peer, strict=True).discover(discover_query()))
    failure = caught.value

    assert failure.kind is CallErrorKind.MALFORMED
    assert dict(failure.headers) == {}


def test_decode_still_takes_its_positional_arguments() -> None:
    with pytest.raises(CallError) as caught:
        decode("discover", 401, _UNAUTHENTICATED.decode(), ResourceResponse)

    assert caught.value.status == 401
    assert dict(caught.value.headers) == {}


# ---------------------------------------------------------------------------
# The delivery fetch
# ---------------------------------------------------------------------------


def test_a_refused_proof_is_asked_for_again(face: Face, peer: Peer, client: ClientFactory) -> None:
    peer.answer(
        Answer.json(
            {"error": "unauthorized", "reason": "pop_sig_invalid"},
            401,
            {AcceptSignatureHeader: POP_ACCEPT_SIGNATURE},
        )
    )

    with pytest.raises(CallError) as caught:
        face.run(client(peer).fetch(peer.url_for("/doc")))
    failure = caught.value

    assert failure.status == 401
    assert failure.headers[AcceptSignatureHeader] == POP_ACCEPT_SIGNATURE
    _assert_not_rendered(failure)


def test_an_edge_403_names_where_the_terms_are(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    rules = "https://publisher.test/.well-known/fora.json"
    peer.answer(
        Answer.json(
            {"error": "forbidden"},
            403,
            {ContentRulesHeader: rules, ExchangeHeader: EXCHANGE_HOST},
        )
    )

    with pytest.raises(CallError) as caught:
        face.run(client(peer).fetch(peer.url_for("/doc")))
    failure = caught.value

    hint = parse_discovery_hint(failure.status or 0, failure.headers)
    assert (hint.content_rules, hint.content_rules_state) == (rules, "valid")
    assert (hint.exchange, hint.exchange_state) == (EXCHANGE_HOST, "valid")


def test_an_edge_redirect_carries_no_fields(face: Face, peer: Peer, client: ClientFactory) -> None:
    peer.answer(
        Answer.bytes(
            headers={"location": f"https://elsewhere.test/doc?token={_PROBE}", "x-probe": _PROBE},
            status=302,
        )
    )

    with pytest.raises(CallError) as caught:
        face.run(client(peer).fetch(peer.url_for("/doc")))
    failure = caught.value

    assert failure.kind is CallErrorKind.UNREACHABLE
    assert dict(failure.headers) == {}
