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
from harness.client import FACE_IDS, FACES, Face, agent_config, call_fails
from harness.signed_peer import SignedPeer
from harness.verbs import VERB_CASES
from wire.models import SetTenantFeeRateRequest, TenantFeeRate

from fora_sdk.client import CallErrorKind
from fora_sdk.wire import ProtocolVersion

_ADMIN_PROTO = (
    Path(__file__).resolve().parents[3] / "proto" / "fora" / "admin" / "v1" / "admin.proto"
)

#: Each RPC the client calls, the verb it is called through, and the path it must reach.
_CALLS: dict[str, tuple[str, str]] = {
    "SetTenantFeeRate": ("set_tenant_fee_rate", "/fora.admin.v1.AdminService/SetTenantFeeRate"),
    "SetReportingPolicy": (
        "set_reporting_policy",
        "/fora.admin.v1.AdminService/SetReportingPolicy",
    ),
    "RequestDomainVerification": (
        "request_domain_verification",
        "/fora.v1.ExchangeService/RequestDomainVerification",
    ),
    "ConfirmDomainVerification": (
        "confirm_domain_verification",
        "/fora.v1.ExchangeService/ConfirmDomainVerification",
    ),
}
#: The admin client's cases in the shared table, by verb.
_CASES = {case.verb: case for case in VERB_CASES if case.face_class == "AdminClient"}


def _admin_rpcs() -> list[str]:
    """Every rpc of AdminService, read from the proto file."""
    text = _ADMIN_PROTO.read_text(encoding="utf-8")
    service = text[text.index("service AdminService") :]
    service = service[: service.index("\n}")]
    return re.findall(r"^\s*rpc (\w+)\(", service, flags=re.MULTILINE)


def test_every_admin_rpc_has_a_call_here() -> None:
    rpcs = _admin_rpcs()
    assert rpcs, "no rpc read from admin.proto; the enumeration is broken"
    assert set(rpcs) <= set(_CALLS), (
        f"AdminService RPCs with no client call: {set(rpcs) - set(_CALLS)}"
    )


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
@pytest.mark.parametrize("rpc", sorted(_CALLS))
def test_each_rpc_reaches_its_path_stamped_signed_and_decoded(face: Face, rpc: str) -> None:
    method, path = _CALLS[rpc]
    case = _CASES[method]
    peer = SignedPeer.answering(case.reply)
    client = face.build("AdminClient", agent_config(base_url="https://admin.test"), peer)

    result = face.run(getattr(client, method)(case.message))

    got = peer.only()
    assert got.request.url.path == path
    assert got.verdict.valid, "the request signature did not verify"
    sent = json.loads(got.request.content)
    assert sent == {"ver": ProtocolVersion, **case.message}
    assert result.model_dump(mode="json", exclude_unset=True) == case.reply


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_a_generated_model_is_accepted(face: Face) -> None:
    case = _CASES["set_tenant_fee_rate"]
    peer = SignedPeer.answering(case.reply)
    client = face.build("AdminClient", agent_config(base_url="https://admin.test"), peer)
    model = SetTenantFeeRateRequest(rate=TenantFeeRate(**case.message["rate"]))

    face.run(client.set_tenant_fee_rate(model))

    assert json.loads(peer.only().request.content) == {"ver": ProtocolVersion, **case.message}


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
@pytest.mark.parametrize("method", ["request_domain_verification", "confirm_domain_verification"])
@pytest.mark.parametrize("exchange", [None, "https://exchange.test"])
def test_a_domain_request_with_no_bare_recipient_is_not_sent(
    face: Face, method: str, exchange: str | None
) -> None:
    peer = SignedPeer.answering({})
    client = face.build("AdminClient", agent_config(base_url="https://admin.test"), peer)
    request = {k: v for k, v in _CASES[method].message.items() if k != "exchange"}
    if exchange is not None:
        request["exchange"] = exchange

    caught = call_fails(lambda: getattr(client, method)(request), face)

    assert caught.kind is CallErrorKind.NOT_SENT
    assert peer.seen == []


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_a_request_the_service_could_only_refuse_is_not_sent(face: Face) -> None:
    peer = SignedPeer.answering({})
    client = face.build("AdminClient", agent_config(base_url="https://admin.test"), peer)

    caught = call_fails(
        lambda: client.set_reporting_policy({"policy": {"required_fields": ["a", "a"]}}), face
    )

    assert caught.kind is CallErrorKind.MALFORMED
    assert peer.seen == []


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_an_unsigned_admin_call_goes_out_unsigned(face: Face) -> None:
    case = _CASES["set_tenant_fee_rate"]
    rec = case.recorder()
    config = agent_config(base_url="https://admin.test", signer=None)
    client = face.build("AdminClient", config, rec)

    face.run(client.set_tenant_fee_rate(case.message))

    assert "signature" not in rec.seen[0].headers
