"""The operator client: ``AdminClient`` (Python side) — mirror of sdk/go/connect/admin_test.go.

It must cover every RPC of ``fora.admin.v1.AdminService`` and the two domain-verification
RPCs of ``fora.v1.ExchangeService``. The admin RPCs are enumerated from the proto file
rather than listed here, so an RPC added to the service fails this suite until the client
carries it.

Each call runs on both faces against an in-process peer that verifies the request
signature with the SDK's own server-side verifier and answers the generated response.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from harness.client import ADMIN_URL, EXCHANGE_URL, FACE_IDS, FACES, Face, agent_config, call_fails
from harness.signed_peer import SignedPeer
from harness.verbs import VERB_CASES
from wire.models import SetTenantFeeRateRequest, TenantFeeRate

from fora_sdk.client import CallErrorKind
from fora_sdk.wire import ProtocolVersion

_ADMIN_PROTO = (
    Path(__file__).resolve().parents[3] / "proto" / "fora" / "admin" / "v1" / "admin.proto"
)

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
    return re.findall(r"^\s*rpc (\w+)\(", service, flags=re.MULTILINE)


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


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
@pytest.mark.parametrize("verb", sorted(_CASES))
def test_each_rpc_reaches_its_path_stamped_signed_and_decoded(face: Face, verb: str) -> None:
    case = _CASES[verb]
    peer = SignedPeer.answering(case.reply)
    client = face.build("AdminClient", agent_config(base_url=ADMIN_URL), peer)

    result = face.run(getattr(client, verb)(case.message))

    got = peer.only()
    assert got.request.url.path == _path(verb)
    assert got.verdict.valid, "the request signature did not verify"
    sent = json.loads(got.request.content)
    assert sent == {"ver": ProtocolVersion, **case.message}
    assert result.model_dump(mode="json", exclude_unset=True) == case.reply


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_a_generated_model_is_accepted(face: Face) -> None:
    case = _CASES["set_tenant_fee_rate"]
    peer = SignedPeer.answering(case.reply)
    client = face.build("AdminClient", agent_config(base_url=ADMIN_URL), peer)
    model = SetTenantFeeRateRequest(rate=TenantFeeRate(**case.message["rate"]))

    face.run(client.set_tenant_fee_rate(model))

    assert json.loads(peer.only().request.content) == {"ver": ProtocolVersion, **case.message}


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
@pytest.mark.parametrize("method", _DOMAIN_VERBS)
@pytest.mark.parametrize("exchange", [None, EXCHANGE_URL])
def test_a_domain_request_with_no_bare_recipient_is_not_sent(
    face: Face, method: str, exchange: str | None
) -> None:
    peer = SignedPeer.answering({})
    client = face.build("AdminClient", agent_config(base_url=ADMIN_URL), peer)
    request = {k: v for k, v in _CASES[method].message.items() if k != "exchange"}
    if exchange is not None:
        request["exchange"] = exchange

    caught = call_fails(lambda: getattr(client, method)(request), face)

    assert caught.kind is CallErrorKind.NOT_SENT
    assert peer.seen == []


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_a_request_the_service_could_only_refuse_is_not_sent(face: Face) -> None:
    peer = SignedPeer.answering({})
    client = face.build("AdminClient", agent_config(base_url=ADMIN_URL), peer)

    caught = call_fails(
        lambda: client.set_reporting_policy({"policy": {"required_fields": ["a", "a"]}}), face
    )

    assert caught.kind is CallErrorKind.MALFORMED
    assert peer.seen == []


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_an_unsigned_admin_call_goes_out_unsigned(face: Face) -> None:
    case = _CASES["set_tenant_fee_rate"]
    rec = case.recorder()
    config = agent_config(base_url=ADMIN_URL, signer=None)
    client = face.build("AdminClient", config, rec)

    face.run(client.set_tenant_fee_rate(case.message))

    assert "signature" not in rec.seen[0].headers
