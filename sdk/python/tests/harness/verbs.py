"""Sample requests and answers for the client verbs."""

from __future__ import annotations

import inspect
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from wire.models import (
    DiscoveryRequest,
    DisputeRequest,
    DomainVerificationConfirmation,
    DomainVerificationRequest,
    GetAccountStatusRequest,
    PushResourcesRequest,
    RefreshCatalogRequest,
    RegisterRequest,
    RemoveResourcesRequest,
    ResourceQuery,
    SetReportingPolicyRequest,
    SetTenantFeeRateRequest,
    UsageReport,
)

from fora_sdk.wire import ProtocolVersion

from .client import CLIENT_CLASSES, REQUESTER, Face, Recorder

if TYPE_CHECKING:
    from fora_sdk.client import ClientConfig


def sample_push() -> dict[str, Any]:
    """A PushResources message listing one free resource."""
    return {
        "exchange": "exchange.test",
        "tenant_id": "tenant-1",
        "entries": [
            {
                "domain": "publisher.test",
                "path": "/x",
                "terms": [
                    {
                        "semantics": "TERM_SEMANTICS_ENUMERATED",
                        "pricing": {"model": "PRICING_MODEL_FREE", "rate": "0"},
                    }
                ],
            }
        ],
    }


#: The client verbs that take a VerifiedOffer or a URL instead of a request message, and why.
NO_MESSAGE_VERBS = {
    "execute": "takes a VerifiedOffer and builds the TransactionRequest itself",
    "fetch": "takes a signed delivery URL",
}


@dataclass(frozen=True)
class VerbCase:
    """One verb, the client class that carries it, its request model, a message, and the
    answer its peer gives when it is not ``verb_answer()``.

    The message is written in the model's field order, which is the order the generated
    model renders in, so the dict and the model can be compared byte for byte. Each one
    leaves at least one optional field unset, so a conversion that emitted declared
    defaults would put a member on the wire the dict never had.
    """

    verb: str
    face_class: str
    model: Any
    message: dict[str, Any]
    reply: dict[str, Any] | None = None

    def recorder(self) -> Recorder:
        """A Recorder that answers this verb: ``reply``, or ``verb_answer()``."""
        return Recorder(self.reply if self.reply is not None else verb_answer())

    def send(
        self, face: Face, config: ClientConfig, message: object, answer: Recorder | None = None
    ) -> Recorder:
        """``answer``, by default a fresh ``recorder()``, once this verb has sent ``message``
        through it on ``face``'s ``face_class`` client built from ``config``."""
        rec = answer if answer is not None else self.recorder()
        face.run(getattr(face.build(self.face_class, config, rec), self.verb)(message))
        return rec


def public_verbs(side: int) -> set[str]:
    """The public verbs of every class in ``CLIENT_CLASSES``, on its async (0) or sync (1)
    face."""
    return {
        name
        for classes in CLIENT_CLASSES.values()
        for name, member in vars(classes[side]).items()
        if not name.startswith("_") and inspect.isfunction(member)
    }


#: A terms digest of the form an Exchange publishes.
TERMS_DIGEST = "sha256:" + "ab" * 32
# A query and a discovery name their requester: the message is required. Its keys are
# in the order the model renders them, so the dict and the model send the same bytes.
_MODEL_ORDER_REQUESTER = {k: REQUESTER[k] for k in ("domain", "id", "type")}
#: An operator's fee rate and reporting policy, as the admin setters send and answer them.
_FEE = {"fee_rate_bps": 250, "notes": "launch rate", "tenant_id": "tenant-1"}
_POLICY = {
    "required_fields": ["consumed_quantity"],
    "tenant_id": "tenant-1",
    "window_seconds": 3600,
}
#: The token an Exchange issues for a domain, and the request that asks it to verify one.
_ISSUED = "tok-1"
_DOMAIN = {"domain": "publisher.example", "exchange": "exchange.test"}
#: One case per client verb that takes a request message.
VERB_CASES = [
    VerbCase(
        "discover",
        "Client",
        ResourceQuery,
        {
            "exchange": "exchange.test",
            "requester": _MODEL_ORDER_REQUESTER,
            "uris": ["https://site.test/a"],
        },
    ),
    VerbCase(
        "discover",
        "Client",
        ResourceQuery,
        {
            "exchange": "exchange.test",
            "requester": _MODEL_ORDER_REQUESTER,
            "uris": ["https://site.test/a"],
            "ver": "9.9",
        },
    ),
    VerbCase(
        "resolve",
        "BrokerClient",
        DiscoveryRequest,
        {"query": "jazz", "requester": _MODEL_ORDER_REQUESTER, "uris": ["https://site.test/a"]},
    ),
    VerbCase(
        "report_usage",
        "Client",
        UsageReport,
        {
            "billing_id": "bill-1",
            "exchange": "exchange.test",
            "idempotency_key": "idem-1",
            "transaction_id": "t-1",
        },
    ),
    VerbCase(
        "dispute",
        "Client",
        DisputeRequest,
        {
            "description": "never arrived",
            "exchange": "exchange.test",
            "idempotency_key": "idem-2",
            "reason": "DISPUTE_REASON_DELIVERY_FAILED",
            "report_id": "r-1",
            "transaction_id": "t-1",
        },
    ),
    VerbCase(
        "register",
        "Client",
        RegisterRequest,
        {
            "exchange": "exchange.test",
            "registration_data": {"legal_entity": "Acme"},
            "terms_digest": TERMS_DIGEST,
        },
    ),
    VerbCase(
        "get_account_status", "Client", GetAccountStatusRequest, {"exchange": "exchange.test"}
    ),
    VerbCase(
        "push_resources",
        "CatalogClient",
        PushResourcesRequest,
        {
            "entries": [
                {
                    "domain": "publisher.test",
                    "path": "/x",
                    "terms": [
                        {
                            "pricing": {"model": "PRICING_MODEL_FREE", "rate": "0"},
                            "semantics": "TERM_SEMANTICS_ENUMERATED",
                        }
                    ],
                }
            ],
            "exchange": "exchange.test",
            "tenant_id": "tenant-1",
        },
    ),
    VerbCase(
        "remove_resources",
        "CatalogClient",
        RemoveResourcesRequest,
        {"exchange": "exchange.test", "paths": ["/x"]},
    ),
    VerbCase(
        "refresh_catalog", "CatalogClient", RefreshCatalogRequest, {"exchange": "exchange.test"}
    ),
    VerbCase(
        "set_tenant_fee_rate",
        "AdminClient",
        SetTenantFeeRateRequest,
        {"rate": _FEE},
        {"ver": ProtocolVersion, "rate": _FEE},
    ),
    VerbCase(
        "set_reporting_policy",
        "AdminClient",
        SetReportingPolicyRequest,
        {"policy": _POLICY},
        {"ver": ProtocolVersion, "policy": _POLICY},
    ),
    VerbCase(
        "request_domain_verification",
        "AdminClient",
        DomainVerificationRequest,
        _DOMAIN,
        {
            "ver": ProtocolVersion,
            "token": _ISSUED,
            "verification_url": f"https://publisher.example/.well-known/fora-verify/{_ISSUED}",
        },
    ),
    VerbCase(
        "confirm_domain_verification",
        "AdminClient",
        DomainVerificationConfirmation,
        {**_DOMAIN, "token": _ISSUED},
        {"ver": ProtocolVersion, "key_id": "k-1"},
    ),
]
#: Each case's test id: its verb and its place in VERB_CASES.
VERB_CASE_IDS = [f"{c.verb}-{i}" for i, c in enumerate(VERB_CASES)]


def verb_answer() -> dict[str, Any]:
    """One body every verb's response model accepts: unknown members are ignored."""
    return {
        "ver": ProtocolVersion,
        "exchange": "exchange.test",
        "billing_ref": "acct-1",
        "report_id": "r-1",
    }
