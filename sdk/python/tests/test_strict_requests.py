"""``ClientConfig.strict_requests``: refuse a request the contract does not describe, before
it is signed.

The generated models ignore a member they do not declare, so a plain dict carrying a
misspelled key passes the field-level check, is signed and sent, and the server drops the
member. A negative test whose mutation is that key then passes while testing nothing.
Under the switch a verb takes only its own generated model, or a RawBody that is sent
exactly as given, and the message as stamped must pass the published strict JSON Schema of
the request and the SDK's cross-field rules.

Pinned on both faces, for every verb that takes a request message: a plain dict, or a model
of another message, is refused before anything is resolved, signed or sent; the verb's
model sends the same bytes with the switch on as with it off; a RawBody is sent unchecked.
Then what only the stamped message shows: a member the client adds itself (the configured
requester, a reflected offer), a cross-field rule the model does not check, and
``validation="off"``, which leaves the switch in force.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, TypeVar

import pytest
from harness.agent import the_agent
from harness.answers import Answer
from harness.clients import FixedEndpoint, FixedRequirements, discover_query
from harness.exchange import EXCHANGE_HOST, signed_offer, verified_offer
from harness.verbs import (
    VERB_CASE_IDS,
    VERB_CASES,
    VerbCase,
    verb_answer,
)
from wire.models import (
    DiscoveryRequest,
    DisputeRequest,
    GetAccountStatusRequest,
    PushResourcesRequest,
    RefreshCatalogRequest,
    ResourceQuery,
)

from fora_sdk.client import CallError, CallErrorKind, ClientConfig, RawBody

if TYPE_CHECKING:
    import httpx
    from harness.clients import ClientFactory
    from harness.faces import Face
    from harness.peers import Peer
    from pydantic import BaseModel

_Message = TypeVar("_Message", bound="BaseModel")
#: The requester the clients send as.
_REQUESTER = the_agent().requester
#: The configured requester with a misspelled key, and how the refusal names it.
_MISSPELLED = {**_REQUESTER, "domian": _REQUESTER["domain"]}
_NAMED = (
    "strict_requests refused the request at /requester: "
    "Additional properties are not allowed ('domian' was unexpected)"
)


class _Probe:
    """An endpoint resolver, a requirements reader and a pre-signing hook, each of which
    records that it was reached. ``reached`` is false when a refusal came before all of
    them: nothing was resolved, read or signed."""

    def __init__(self, peer: Peer) -> None:
        self.endpoint = FixedEndpoint(peer.url)
        self.requirements = FixedRequirements()
        self.signed: list[httpx.Request] = []

    def before_sign(self, request: httpx.Request) -> httpx.Request:
        self.signed.append(request)
        return request

    @property
    def reached(self) -> bool:
        return bool(self.endpoint.asked or self.requirements.calls or self.signed)

    def config(self, **overrides: Any) -> dict[str, Any]:
        return {
            "registration_requirements": self.requirements,
            "endpoint_resolver": self.endpoint,
            "before_sign": self.before_sign,
            **overrides,
        }


def _refused(
    face: Face, peer: Peer, client: ClientFactory, case: VerbCase, message: Any, **config: Any
) -> str:
    """The refusal's text, after checking it is MALFORMED and that nothing was sent."""
    sdk = client(peer, role=case.role, **config)
    with pytest.raises(CallError) as caught:
        case.send(face, sdk, message)
    assert caught.value.kind is CallErrorKind.MALFORMED
    assert peer.requests == []
    return str(caught.value)


def _another(model: type[BaseModel]) -> BaseModel:
    """A valid model of some other request message than ``model``."""
    other = RefreshCatalogRequest if model is GetAccountStatusRequest else GetAccountStatusRequest
    return other(exchange=EXCHANGE_HOST)


@pytest.mark.parametrize("case", VERB_CASES, ids=VERB_CASE_IDS)
def test_a_plain_dict_is_refused_before_anything_is_resolved_signed_or_sent(
    face: Face, peer: Peer, client: ClientFactory, case: VerbCase
) -> None:
    peer.answer(case.answer())
    message = case.at(peer).message
    probe = _Probe(peer)
    refusal = _refused(
        face, peer, client, case, dict(message), **probe.config(strict_requests=True)
    )

    assert refusal.endswith(
        f"strict_requests refuses a plain dict; pass wire.models.{case.model.__name__}, "
        "or RawBody to send a body exactly as given"
    )
    assert not probe.reached
    # The same dict with the switch off is signed and sent, so the probe's silence above
    # is the refusal's doing.
    control = _Probe(peer)
    case.send(face, client(peer, role=case.role, **control.config()), dict(message))
    peer.only()
    assert control.signed


@pytest.mark.parametrize("case", VERB_CASES, ids=VERB_CASE_IDS)
def test_a_model_of_another_message_is_refused_the_same_way(
    face: Face, peer: Peer, client: ClientFactory, case: VerbCase
) -> None:
    other = _another(case.model)
    probe = _Probe(peer)
    refusal = _refused(face, peer, client, case, other, **probe.config(strict_requests=True))

    assert refusal.endswith(
        f"strict_requests refuses a value of type {type(other).__name__}; "
        f"pass wire.models.{case.model.__name__}, or RawBody to send a body exactly as given"
    )
    assert not probe.reached


@pytest.mark.parametrize("case", VERB_CASES, ids=VERB_CASE_IDS)
def test_the_model_sends_the_same_bytes_with_the_switch_on_as_off(
    face: Face, peer: Peer, client: ClientFactory, case: VerbCase
) -> None:
    peer.answer(case.answer())
    model = case.model.model_validate(case.at(peer).message)

    case.send(face, client(peer, role=case.role, strict_requests=True), model)
    case.send(face, client(peer, role=case.role), model)

    on, off = peer.requests
    assert on.url == off.url
    assert on.body == off.body


@pytest.mark.parametrize("case", VERB_CASES, ids=VERB_CASE_IDS)
def test_a_raw_body_is_sent_exactly_as_given(
    face: Face, peer: Peer, client: ClientFactory, case: VerbCase
) -> None:
    """Raw mode is how a test puts a message the SDK would never build on the wire, so the
    switch does not reach it: no member is checked and none is added."""
    peer.answer(case.answer())
    body = json.dumps({**case.at(peer).message, "not_a_member": True}).encode()

    case.send(face, client(peer, role=case.role, strict_requests=True), RawBody(body))

    assert [r.body for r in peer.requests] == [body]


def _naming_no_requester(message: _Message) -> _Message:
    """``message`` with its requester emptied. A model names none only this way: a copy's
    update skips validation."""
    return message.model_copy(update={"requester": None})


def _query_naming_no_requester() -> ResourceQuery:
    return _naming_no_requester(
        ResourceQuery(exchange=EXCHANGE_HOST, uris=discover_query()["uris"], requester=_REQUESTER)
    )


def _call_naming_the_requester(
    face: Face, client: ClientFactory, peer: Peer, verb: str, **config: Any
) -> None:
    """Run a verb that stamps the configured requester onto what it sends. A purchase
    always does. A query does when its message names none."""
    if verb == "discover":
        face.run(client(peer, **config).discover(_query_naming_no_requester()))
    elif verb == "resolve":
        request = DiscoveryRequest(
            query="jazz", uris=discover_query()["uris"], requester=_REQUESTER
        )
        sdk = client(peer, role="broker", **config)
        face.run(sdk.resolve(_naming_no_requester(request)))
    else:
        offer, public = signed_offer()
        sdk = client(peer, **config)
        face.run(sdk.execute(verified_offer(offer, public), idempotency_key="i"))


@pytest.mark.parametrize("verb", ["discover", "resolve", "execute"])
def test_an_unknown_member_of_the_configured_requester_is_refused_and_named(
    face: Face, peer: Peer, client: ClientFactory, verb: str
) -> None:
    """The requester is configuration the client stamps, not a model the caller built, so
    only the check of the stamped message can see a key misspelled in it."""
    peer.answer(Answer.json(verb_answer()))
    with pytest.raises(CallError) as caught:
        _call_naming_the_requester(
            face, client, peer, verb, requester=_MISSPELLED, strict_requests=True
        )
    assert caught.value.kind is CallErrorKind.MALFORMED
    assert str(caught.value).endswith(_NAMED)
    assert peer.requests == []
    # With the switch off the model ignores the key, and it goes out on the wire.
    _call_naming_the_requester(face, client, peer, verb, requester=_MISSPELLED)
    assert peer.only().json()["requester"]["domian"] == _REQUESTER["domain"]


def test_a_reflected_offer_carrying_a_member_this_sdk_does_not_know_is_refused(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    """A purchase reflects each offer exactly as discovery returned it, so an offer from a
    newer minor version carries its new member into the request. Its signature verifies;
    the switch refuses the message all the same, naming where the member sits."""
    offer, public = signed_offer(future_member="x")
    verified = verified_offer(offer, public)

    peer.answer(Answer.json(verb_answer()))
    with pytest.raises(CallError) as caught:
        face.run(client(peer, strict_requests=True).execute(verified, idempotency_key="i"))
    assert caught.value.kind is CallErrorKind.MALFORMED
    assert str(caught.value).endswith(
        "strict_requests refused the request at /items/0/offer: "
        "Additional properties are not allowed ('future_member' was unexpected)"
    )
    assert peer.requests == []
    # With the switch off it is reflected as received, which is what a purchase does.
    face.run(client(peer).execute(verified, idempotency_key="i"))
    assert peer.only().json()["items"][0]["offer"]["future_member"] == "x"


def test_a_cross_field_rule_the_model_does_not_check_is_refused(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    """A catalog term carries its price (``resource_entry.terms.pricing_required``). The
    generated model checks each field, not rules across them, so without the switch the
    push is sent and only the server can refuse it."""
    case = VerbCase("push_resources", "CatalogClient", PushResourcesRequest, {})
    peer.answer(case.answer())
    message = PushResourcesRequest.model_validate(
        {
            "entries": [
                {
                    "domain": "publisher.test",
                    "path": "/x",
                    "terms": [{"semantics": "TERM_SEMANTICS_ENUMERATED"}],
                }
            ],
            "exchange": EXCHANGE_HOST,
            "tenant_id": "tenant-1",
        }
    )

    refusal = _refused(face, peer, client, case, message, strict_requests=True)

    assert refusal.endswith(
        "strict_requests refused the request: cross-field rule(s) "
        "resource_entry.terms.pricing_required"
    )
    case.send(face, client(peer, role=case.role), message)
    assert len(peer.requests) == 1


def test_validation_off_leaves_the_switch_in_force(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    """``validation`` governs the generated model's check and nothing else: turning it off
    neither lets a plain dict through nor skips the check of the stamped message."""
    case = VERB_CASES[0]
    assert case.verb == "discover"

    refusal = _refused(
        face, peer, client, case, dict(case.message), strict_requests=True, validation="off"
    )
    assert "strict_requests refuses a plain dict" in refusal

    config = {"strict_requests": True, "validation": "off", "requester": _MISSPELLED}
    assert _refused(face, peer, client, case, _query_naming_no_requester(), **config).endswith(
        _NAMED
    )


def test_the_switch_is_off_by_default() -> None:
    assert ClientConfig(base_url=f"https://{EXCHANGE_HOST}").strict_requests is False


def test_a_keyword_the_model_does_not_declare_is_dropped_before_the_switch_sees_it(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    """The generated models ignore an undeclared member, the forward-compatible choice for
    an answer, so a misspelled keyword never reaches the SDK and the request goes out
    without it. A type checker reports the keyword, because the models are dataclass
    transforms; that is where this mistake is caught. Pinned so the documented gap stays
    the one described."""
    case = VerbCase("dispute", "Client", DisputeRequest, {})
    peer.answer(case.answer())
    misspelled: dict[str, Any] = {
        "descripton": "never arrived",
        "exchange": peer.host,
        "idempotency_key": "idem-2",
        "reason": "DISPUTE_REASON_DELIVERY_FAILED",
        "report_id": "r-1",
        "transaction_id": "t-1",
    }

    case.send(
        face, client(peer, role=case.role, strict_requests=True), DisputeRequest(**misspelled)
    )

    sent = peer.only().json()
    assert "descripton" not in sent
    assert "description" not in sent
