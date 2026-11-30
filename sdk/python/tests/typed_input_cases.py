"""The typed-request cases the client suites share: every verb that takes a request
message, the face class that carries it, its generated model and a message for it.

The typed-inputs suite proves a verb sends the same bytes for the model as for the dict;
the strict-requests suite reuses the same cases for the strict switch. Split out of the
typed-inputs suite so neither test file imports the other.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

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

if TYPE_CHECKING:
    from client_harness import Face
    from recorder import Recorder

    from fora_sdk.client import ClientConfig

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
CASE_IDS = [f"{c.verb}-{i}" for i, c in enumerate(CASES)]


def typed_classes(face: Face) -> dict[str, Any]:
    """``face``'s client classes these cases cover: every class but the admin client's.
    The strict-requests suite adds the admin client, with cases of its own."""
    return {kind: cls for kind, cls in face.classes().items() if kind != "AdminClient"}


def send(face: Face, case: Case, message: Any, config: ClientConfig, rec: Recorder) -> None:
    """Send ``message`` through ``case``'s verb, on ``face``'s client of the case's class,
    configured by ``config`` and sending through ``rec``."""
    face.run(getattr(face.make(case.face_class, config, rec), case.verb)(message))


def verb_answer() -> dict[str, Any]:
    # One body every verb's response model accepts: unknown members are ignored.
    return {"ver": "1.0", "exchange": "exchange.test", "billing_ref": "acct-1", "report_id": "r-1"}
