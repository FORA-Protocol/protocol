"""The operator client: ``AdminClient`` (Python side) — mirror of sdk/go/connect/admin_test.go.

It must cover every RPC of ``fora.admin.v1.AdminService`` and the two domain-verification
RPCs of ``fora.v1.ExchangeService``. The admin RPCs are enumerated from the proto file
rather than listed here, so an RPC added to the service fails this suite until the client
carries it.

Each call runs on both faces against a peer on the peer network that verifies the request
signature with the SDK's own server-side verifier and answers the generated response.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import pytest
from harness.answers import Answer
from harness.corpus import REPO_ROOT
from harness.exchange import EXCHANGE_HOST
from harness.verbs import VERB_CASES
from wire.models import SetTenantFeeRateRequest, TenantFeeRate

from fora_sdk.client import CallError, CallErrorKind
from fora_sdk.wire import ProtocolVersion

if TYPE_CHECKING:
    from harness.agent import Agent
    from harness.clients import ClientFactory
    from harness.faces import Face
    from harness.peers import Peer

#: ``EXCHANGE_HOST`` as a URL: not a bare domain, so a recipient field refuses it.
EXCHANGE_URL = f"https://{EXCHANGE_HOST}"

_ADMIN_PROTO = REPO_ROOT / "proto" / "fora" / "admin" / "v1" / "admin.proto"

#: The admin client's cases in the shared table, by verb.
_CASES = {case.verb: case for case in VERB_CASES if case.face_class == "AdminClient"}
#: The verbs whose request names the Exchange that holds the domain.
_DOMAIN_VERBS = sorted(verb for verb, case in _CASES.items() if "exchange" in case.message)


def _rpc(verb: str) -> str:
    """The RPC ``verb`` calls: the verb in UpperCamelCase."""
    return "".join(part.title() for part in verb.split("_"))


def _admin_rpcs() -> list[str]:
    """Every rpc of AdminService, read from the proto file."""
    text = _ADMIN_PROTO.read_text(encoding="utf-8")
    service = text[text.index("service AdminService") :]
    service = service[: service.index("\n}")]
    return [str(name) for name in re.findall(r"^\s*rpc (\w+)\(", service, flags=re.MULTILINE)]


def _path(verb: str) -> str:
    """The path ``verb`` must reach: an rpc of AdminService, or else of ExchangeService."""
    rpc = _rpc(verb)
    service = "fora.admin.v1.AdminService" if rpc in _admin_rpcs() else "fora.v1.ExchangeService"
    return f"/{service}/{rpc}"


def test_every_admin_rpc_has_a_call_here() -> None:
    rpcs = _admin_rpcs()
    assert rpcs, "no rpc read from admin.proto; the enumeration is broken"
    calls = {_rpc(verb) for verb in _CASES}
    assert set(rpcs) <= calls, f"AdminService RPCs with no client call: {set(rpcs) - calls}"


@pytest.mark.parametrize("verb", sorted(_CASES))
def test_each_rpc_reaches_its_path_stamped_signed_and_decoded(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent, verb: str
) -> None:
    case = _CASES[verb]
    peer.verify_with(agent.resolver())
    peer.answer(case.answer())
    sdk = client(peer, role="admin")

    result = face.run(getattr(sdk, verb)(case.message))

    got = peer.only()
    assert got.path == _path(verb)
    assert got.verdict is not None
    assert got.verdict.valid, "the request signature did not verify"
    sent = got.json()
    assert sent == {"ver": ProtocolVersion, **case.message}
    assert result.model_dump(mode="json", exclude_unset=True) == case.reply


def test_a_generated_model_is_accepted(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    case = _CASES["set_tenant_fee_rate"]
    peer.verify_with(agent.resolver())
    peer.answer(case.answer())
    sdk = client(peer, role="admin")
    model = SetTenantFeeRateRequest(rate=TenantFeeRate(**case.message["rate"]))

    face.run(sdk.set_tenant_fee_rate(model))

    assert peer.only().json() == {"ver": ProtocolVersion, **case.message}


@pytest.mark.parametrize("method", _DOMAIN_VERBS)
@pytest.mark.parametrize("exchange", [None, EXCHANGE_URL])
def test_a_domain_request_with_no_bare_recipient_is_not_sent(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent, method: str, exchange: str | None
) -> None:
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json({}))
    sdk = client(peer, role="admin")
    request = {k: v for k, v in _CASES[method].message.items() if k != "exchange"}
    if exchange is not None:
        request["exchange"] = exchange

    with pytest.raises(CallError) as caught:
        face.run(getattr(sdk, method)(request))

    assert caught.value.kind is CallErrorKind.NOT_SENT
    assert peer.requests == []


def test_a_request_the_service_could_only_refuse_is_not_sent(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json({}))
    sdk = client(peer, role="admin")

    with pytest.raises(CallError) as caught:
        face.run(sdk.set_reporting_policy({"policy": {"required_fields": ["a", "a"]}}))

    assert caught.value.kind is CallErrorKind.MALFORMED
    assert peer.requests == []


def test_an_unsigned_admin_call_goes_out_unsigned(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    case = _CASES["set_tenant_fee_rate"]
    peer.answer(case.answer())
    sdk = client(peer, role="admin", signer=None)

    face.run(sdk.set_tenant_fee_rate(case.message))

    assert peer.requests[0].header("signature") is None
