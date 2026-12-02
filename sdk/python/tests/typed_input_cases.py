"""The request messages every verb that takes one is driven with, by the typed-input and
the strict-request tests.

Each ``Case`` names a verb, the client class that carries it, its generated request model
and a message. ``CASES`` covers every verb of ``Client``, ``BrokerClient`` and
``CatalogClient`` that takes a request message; ``OUTSIDE_THE_CLAUSE`` names the verbs that
take something else. ``any_answer`` is one response body every one of those verbs accepts.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from wire.models import (
    DiscoveryRequest,
    DisputeRequest,
    GetAccountStatusRequest,
    PushResourcesRequest,
    RefreshCatalogRequest,
    RegisterRequest,
    RemoveResourcesRequest,
    ResourceQuery,
    UsageReport,
)

#: The verbs that take a VerifiedOffer or a URL instead of a request message.
OUTSIDE_THE_CLAUSE = {
    "execute": "takes a VerifiedOffer and builds the TransactionRequest itself",
    "fetch": "takes a signed delivery URL",
}


@dataclass(frozen=True)
class Case:
    """One verb, the face class that carries it, its request model, and a message.

    The message is written in the model's field order, which is the order the generated
    model renders in, so the dict and the model can be compared byte for byte. Each one
    leaves at least one optional field unset, so a conversion that emitted declared
    defaults would put a member on the wire the dict never had.
    """

    verb: str
    face_class: str
    model: Any
    message: dict[str, Any]


_DIGEST = "sha256:" + "ab" * 32
# A query and a discovery name their requester: the message is required. Its keys are
# in the order the model renders them, so the dict and the model send the same bytes.
_REQUESTER = {"domain": "agent.test", "id": "agent", "type": "REQUESTER_TYPE_AGENT"}
CASES = [
    Case(
        "discover",
        "Client",
        ResourceQuery,
        {"exchange": "exchange.test", "requester": _REQUESTER, "uris": ["https://site.test/a"]},
    ),
    Case(
        "discover",
        "Client",
        ResourceQuery,
        {
            "exchange": "exchange.test",
            "requester": _REQUESTER,
            "uris": ["https://site.test/a"],
            "ver": "9.9",
        },
    ),
    Case(
        "resolve",
        "BrokerClient",
        DiscoveryRequest,
        {"query": "jazz", "requester": _REQUESTER, "uris": ["https://site.test/a"]},
    ),
    Case(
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
    Case(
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
    Case(
        "register",
        "Client",
        RegisterRequest,
        {
            "exchange": "exchange.test",
            "registration_data": {"legal_entity": "Acme"},
            "terms_digest": _DIGEST,
        },
    ),
    Case("get_account_status", "Client", GetAccountStatusRequest, {"exchange": "exchange.test"}),
    Case(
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
    Case(
        "remove_resources",
        "CatalogClient",
        RemoveResourcesRequest,
        {"exchange": "exchange.test", "paths": ["/x"]},
    ),
    Case("refresh_catalog", "CatalogClient", RefreshCatalogRequest, {"exchange": "exchange.test"}),
]


def any_answer() -> dict[str, Any]:
    """One body every verb's response model accepts: unknown members are ignored."""
    return {"ver": "1.0", "exchange": "exchange.test", "billing_ref": "acct-1", "report_id": "r-1"}
