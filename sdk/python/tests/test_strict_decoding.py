"""Strict response decoding: ``ClientConfig(strict=True)``.

The generated models accept a field they do not know, because a peer on a newer minor
version may send one. A conformance harness wants the opposite, so a strict client
refuses an answer carrying an unknown field at any depth, an answer breaking a
field-level rule, and an answer breaking a cross-field rule the proto states. The shape
comes from the published strict JSON Schema of the response message and the SDK's
cross-field rules — nothing here restates it.

Each case runs the real client on both faces against a peer that verifies the
request signature, and contrasts the strict client with the default one on the same
answer, so a passing refusal cannot come from something other than ``strict``.
"""

from __future__ import annotations

import base64
import json
from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clients import FixedEndpoint
from harness.exchange import EXCHANGE_HOST, signed_offer, verified_offer
from harness.verbs import TERMS_DIGEST, verb_answer
from wire.models import ResourceResponse

from fora_sdk.client import CallError, CallErrorKind
from fora_sdk.client._answer import decode
from fora_sdk.wire import ProtocolVersion

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.agent import Agent
    from harness.clients import ClientFactory
    from harness.faces import Face
    from harness.peers import Peer

_QUERY = {"exchange": EXCHANGE_HOST, "uris": ["https://publisher.example/a"]}


def _serve(peer: Peer, agent: Agent, answer: Any, status: int = 200) -> None:
    """Have ``peer`` verify each request's signature and answer ``answer``."""
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json(answer, status))


def _purchase(client: ClientFactory, peer: Peer, **config: Any) -> Any:
    """The awaitable of an ``execute`` of one verified offer of ``peer``'s Exchange, by a
    client built with ``config``: a verb whose request the client builds itself."""
    offer = verified_offer(*signed_offer(peer.host, "offer-good"))
    return client(peer, role="account", **config).execute(offer)


def _refused(face: Face, call: Callable[[], Any]) -> CallError:
    with pytest.raises(CallError) as caught:
        face.run(call())
    assert caught.value.kind is CallErrorKind.MALFORMED
    return caught.value


def _discover_fails(face: Face, client: ClientFactory, peer: Peer, **config: Any) -> CallError:
    """The CallError ``discover`` of ``_QUERY`` raises on ``face`` for a client built with
    ``config``."""
    with pytest.raises(CallError) as caught:
        face.run(client(peer, **config).discover(_QUERY))
    return caught.value


def test_an_unknown_top_level_field_is_refused(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    _serve(peer, agent, {**verb_answer(), "surprise": 1})

    # The default client accepts it: a newer minor version may add a field.
    face.run(client(peer, strict=False).discover(_QUERY))

    err = _refused(face, lambda: client(peer, strict=True).discover(_QUERY))
    assert "surprise" in str(err)


def test_an_unknown_field_deep_in_the_answer_is_refused(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    _serve(
        peer,
        agent,
        {
            "ver": ProtocolVersion,
            "items": [{"offer_id": "o-1", "cost": {"amount": "1", "currency": "USD", "x": 1}}],
        },
    )
    face.run(_purchase(client, peer, strict=False))

    err = _refused(face, lambda: _purchase(client, peer, strict=True))
    assert "/items/0/cost" in str(err)


def test_a_null_message_field_is_an_absent_one(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    # A FORA server emits unpopulated fields, so an unset message arrives as null.
    _serve(
        peer,
        agent,
        {
            **verb_answer(),
            "rate_limit": None,
            "offer_groups": [],
            "offers": [],
            "ext": {"vendor": None},
        },
    )
    result = face.run(client(peer, strict=True).discover(_QUERY))
    assert result.exchange == EXCHANGE_HOST


def test_a_field_level_rule_is_enforced(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    # TransactionResponse.items[].restriction_mismatches is an enum list; a name it does
    # not define is refused by the strict schema.
    _serve(
        peer,
        agent,
        {
            "ver": ProtocolVersion,
            "items": [{"offer_id": "o-1", "restriction_mismatches": ["NOPE"]}],
        },
    )
    err = _refused(face, lambda: _purchase(client, peer, strict=True))
    assert "restriction_mismatches" in str(err)


def test_a_cross_field_rule_on_a_nested_message_is_refused_with_and_without_strict(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    # Pricing.per_unit.requires_unit, on an offer two levels down.
    offer = {
        "offer_id": "o-1",
        "exchange": EXCHANGE_HOST,
        "pricing": {"model": "PRICING_MODEL_PER_UNIT", "rate": "1", "currency": "USD"},
    }
    _serve(peer, agent, {**verb_answer(), "offers": [offer]})

    # Every client refuses an answer that breaks a cross-field rule; ``strict`` says so in
    # its own words, which is how the two are told apart.
    lenient = _refused(face, lambda: client(peer, strict=False).discover(_QUERY))
    assert "peer answer breaks the contract" in str(lenient)
    assert "pricing.per_unit.requires_unit" in str(lenient)
    err = _refused(face, lambda: client(peer, strict=True).discover(_QUERY))
    assert "strict decoding refused the answer" in str(err)
    assert "pricing.per_unit.requires_unit" in str(err)


def test_a_cross_field_rule_on_the_answer_itself_is_refused_with_and_without_strict(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    _serve(peer, agent, {"ver": ProtocolVersion, "terms_digest": TERMS_DIGEST})

    request = {"exchange": peer.host}
    rule = "get_account_status_response.terms_digest_requires_billing_ref"
    lenient = client(peer, strict=False, endpoint_resolver=FixedEndpoint(peer.url))
    refused = _refused(face, lambda: lenient.get_account_status(request))
    assert "peer answer breaks the contract" in str(refused)
    assert rule in str(refused)

    strict = client(peer, strict=True, endpoint_resolver=FixedEndpoint(peer.url))
    err = _refused(face, lambda: strict.get_account_status(request))
    assert "strict decoding refused the answer" in str(err)
    assert rule in str(err)


def test_an_error_envelope_with_an_unknown_member_is_refused(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    _serve(peer, agent, {"code": "permission_denied", "extra": 1}, 403)

    # The default client reads the peer's refusal and ignores the member.
    assert _discover_fails(face, client, peer, strict=False).kind is CallErrorKind.REFUSED

    # The strict client refuses the envelope, and keeps the code the peer answered with.
    err = _discover_fails(face, client, peer, strict=True)
    assert err.kind is CallErrorKind.MALFORMED
    assert err.code == "permission_denied"
    assert err.status == 403
    assert err.detail is None
    assert "extra" in str(err)


def _denial_value(extra: bytes = b"") -> str:
    """A binary ErrorDetail (a transaction denial), base64 the way connect-go writes it."""

    reason = b"\x08\x02"  # TransactionDenial.reason = INSUFFICIENT_BALANCE
    raw = b"\x12\x02ok" + b"\x52" + bytes([len(reason)]) + reason + extra
    return base64.b64encode(raw).decode().rstrip("=")


def _envelope(**members: Any) -> str:
    return json.dumps(members)


def _entry(**members: Any) -> dict[str, Any]:
    return members


_DETAIL = "fora.v1.ErrorDetail"

#: (name, status, body, refused by a strict decode). Every case also runs leniently, which
#: must not refuse it as malformed: the strict refusal comes from ``strict`` alone.
_ENVELOPE_CASES: list[tuple[str, int, str, bool]] = [
    (
        "valid envelope",
        403,
        _envelope(
            code="permission_denied",
            message="no",
            details=[_entry(type=_DETAIL, value=_denial_value())],
        ),
        False,
    ),
    (
        "null members read as absent",
        500,
        _envelope(code="internal", message=None, details=None),
        False,
    ),
    (
        "a detail of another type is not decoded",
        500,
        _envelope(
            code="internal",
            details=[_entry(type="google.rpc.RetryInfo", value="AA", debug={"any": "thing"})],
        ),
        False,
    ),
    ("a body that is not JSON is a gateway's", 502, "<html>bad gateway</html>", False),
    ("an empty body is a gateway's", 503, "", False),
    ("no code", 500, _envelope(message="x"), True),
    ("code not a Connect code", 500, _envelope(code="teapot"), True),
    ("code not a string", 500, _envelope(code=13), True),
    ("message not a string", 500, _envelope(code="internal", message=1), True),
    ("JSON but not an object", 500, json.dumps(["internal"]), True),
    ("details not an array", 500, _envelope(code="internal", details={}), True),
    (
        "entry with an unknown member",
        500,
        _envelope(code="internal", details=[_entry(type="x", value="AA", extra=1)]),
        True,
    ),
    ("entry with no type", 500, _envelope(code="internal", details=[_entry(value="AA")]), True),
    (
        "entry with neither value nor debug",
        500,
        _envelope(code="internal", details=[_entry(type="x")]),
        True,
    ),
    (
        "value not base64",
        500,
        _envelope(code="internal", details=[_entry(type="x", value="*not*")]),
        True,
    ),
    (
        "binary ErrorDetail with an unknown field",
        403,
        _envelope(
            code="permission_denied",
            details=[_entry(type=_DETAIL, value=_denial_value(b"\x98\x06\x01"))],
        ),
        True,
    ),
    (
        "debug projection that is not an object",
        403,
        _envelope(code="permission_denied", details=[_entry(type=_DETAIL, debug="x")]),
        True,
    ),
    (
        "debug projection setting two reasons",
        403,
        _envelope(
            code="permission_denied",
            details=[
                _entry(
                    type=_DETAIL,
                    debug={
                        "transactionDenial": {"reason": "DENIAL_REASON_INSUFFICIENT_BALANCE"},
                        "disputeFailure": {"reason": "DISPUTE_FAILURE_REASON_DUPLICATE"},
                    },
                )
            ],
        ),
        True,
    ),
]


@pytest.mark.parametrize(
    ("status", "body", "refused"),
    [c[1:] for c in _ENVELOPE_CASES],
    ids=[c[0] for c in _ENVELOPE_CASES],
)
def test_error_envelope_rules(status: int, body: str, refused: bool) -> None:
    with pytest.raises(CallError) as lenient_caught:
        decode("discover", status, body, ResourceResponse)
    lenient = lenient_caught.value
    assert lenient.kind is not CallErrorKind.MALFORMED

    with pytest.raises(CallError) as strict_caught:
        decode("discover", status, body, ResourceResponse, strict=True)
    strict = strict_caught.value
    assert (strict.kind is CallErrorKind.MALFORMED) is refused, str(strict)
    # The strict read keeps the code the lenient read reports, refused or not.
    assert strict.code == lenient.code
