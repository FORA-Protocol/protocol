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

from .client import CLIENT_CLASSES, EXCHANGE_HOST, REQUESTER, Face, Recorder

if TYPE_CHECKING:
    from fora_sdk.client import ClientConfig


def sample_push() -> dict[str, Any]:
    """A PushResources message listing one free resource, in the model's field order."""
    return {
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
        "exchange": EXCHANGE_HOST,
        "tenant_id": "tenant-1",
    }


_TAKES_AN_OFFER = "takes a VerifiedOffer and builds the TransactionRequest itself"
#: The verbs, each as (client class, verb), that take a VerifiedOffer or a URL instead of
#: a request message, and why.
NO_MESSAGE_VERBS = {
    ("Client", "execute"): _TAKES_AN_OFFER,
    ("BrokerClient", "execute"): _TAKES_AN_OFFER,
    ("Client", "fetch"): "takes a signed delivery URL",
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


def public_verbs(face: Face) -> set[tuple[str, str]]:
    """The public verbs of ``face``'s class of each client in ``CLIENT_CLASSES``, each as
    (client class, verb)."""
    return {
        (face_class, name)
        for face_class in CLIENT_CLASSES
        for name, member in vars(face.client_class(face_class)).items()
        if not name.startswith("_") and inspect.isfunction(member)
    }


#: A terms digest of the form an Exchange publishes.
TERMS_DIGEST = "sha256:" + "ab" * 32
#: An operator's fee rate and reporting policy, as the admin setters send and answer them.
_FEE = {"fee_rate_bps": 250, "notes": "launch rate", "tenant_id": "tenant-1"}
_POLICY = {
    "required_fields": ["consumed_quantity"],
    "tenant_id": "tenant-1",
    "window_seconds": 3600,
}
#: The token an Exchange issues for a domain, and the request that asks it to verify one.
_ISSUED = "tok-1"
_DOMAIN = {"domain": "publisher.example", "exchange": EXCHANGE_HOST}
#: The cases of the verbs that take a request message: at least one per verb of each
#: client class, and two for discover.
VERB_CASES = [
    VerbCase(
        "discover",
        "Client",
        ResourceQuery,
        {
            "exchange": EXCHANGE_HOST,
            "requester": REQUESTER,
            "uris": ["https://site.test/a"],
        },
    ),
    VerbCase(
        "discover",
        "Client",
        ResourceQuery,
        {
            "exchange": EXCHANGE_HOST,
            "requester": REQUESTER,
            "uris": ["https://site.test/a"],
            "ver": "9.9",
        },
    ),
    VerbCase(
        "resolve",
        "BrokerClient",
        DiscoveryRequest,
        {"query": "jazz", "requester": REQUESTER, "uris": ["https://site.test/a"]},
    ),
    VerbCase(
        "report_usage",
        "Client",
        UsageReport,
        {
            "billing_id": "bill-1",
            "exchange": EXCHANGE_HOST,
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
            "exchange": EXCHANGE_HOST,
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
            "exchange": EXCHANGE_HOST,
            "registration_data": {"legal_entity": "Thistlecomb"},
            "terms_digest": TERMS_DIGEST,
        },
    ),
    VerbCase("get_account_status", "Client", GetAccountStatusRequest, {"exchange": EXCHANGE_HOST}),
    VerbCase("push_resources", "CatalogClient", PushResourcesRequest, sample_push()),
    VerbCase(
        "remove_resources",
        "CatalogClient",
        RemoveResourcesRequest,
        {"exchange": EXCHANGE_HOST, "paths": ["/x"]},
    ),
    VerbCase(
        "refresh_catalog", "CatalogClient", RefreshCatalogRequest, {"exchange": EXCHANGE_HOST}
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
    """A discovery answer from ``EXCHANGE_HOST``, which each verb's default (not strict) read
    accepts."""
    return {"ver": ProtocolVersion, "exchange": EXCHANGE_HOST}
