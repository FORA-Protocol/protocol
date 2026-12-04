"""The catalog verbs: CatalogService's push, remove and refresh.

A publisher's catalog is pushed to the Exchange it chose, at the address it configured.
Both faces of :class:`CatalogClient` share these plans, the way every other client shares
:mod:`._planning`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from wire.models import (
    PushResourcesRequest,
    PushResourcesResponse,
    RefreshCatalogRequest,
    RefreshCatalogResponse,
    RemoveResourcesRequest,
    RemoveResourcesResponse,
)

from ._call import RawBody, validate_request
from ._fields import _str_field
from ._planning import (
    ClientConfig,
    Plan,
    RequestMessage,
    _plan,
    _require_recipient,
    _Route,
    _stamp_ver,
    decode_answer,
)

if TYPE_CHECKING:
    from ._call import Answer

CATALOG_SERVICE = "fora.v1.CatalogService"


@dataclass(frozen=True)
class _CatalogVerb:
    """One catalog verb: its name, its request model, and its RPC method."""

    op: str
    model: Any
    method: str


_PUSH_RESOURCES = _CatalogVerb("push resources", PushResourcesRequest, "PushResources")
_REMOVE_RESOURCES = _CatalogVerb("remove resources", RemoveResourcesRequest, "RemoveResources")
_REFRESH_CATALOG = _CatalogVerb("refresh catalog", RefreshCatalogRequest, "RefreshCatalog")


def plan_push_resources(cfg: ClientConfig, request: RequestMessage) -> Plan:
    """Assemble PushResources. See :func:`_plan_catalog` for the envelope rule."""
    return _plan_catalog(cfg, _PUSH_RESOURCES, request)


def finish_push_resources(plan: Plan, answer: Answer) -> PushResourcesResponse:
    return decode_answer(plan, answer, PushResourcesResponse)


def plan_remove_resources(cfg: ClientConfig, request: RequestMessage) -> Plan:
    """Assemble RemoveResources. See :func:`_plan_catalog` for the envelope rule."""
    return _plan_catalog(cfg, _REMOVE_RESOURCES, request)


def finish_remove_resources(plan: Plan, answer: Answer) -> RemoveResourcesResponse:
    return decode_answer(plan, answer, RemoveResourcesResponse)


def plan_refresh_catalog(cfg: ClientConfig, request: RequestMessage) -> Plan:
    """Assemble RefreshCatalog. See :func:`_plan_catalog` for the envelope rule."""
    return _plan_catalog(cfg, _REFRESH_CATALOG, request)


def finish_refresh_catalog(plan: Plan, answer: Answer) -> RefreshCatalogResponse:
    return decode_answer(plan, answer, RefreshCatalogResponse)


def _plan_catalog(cfg: ClientConfig, verb: _CatalogVerb, message: RequestMessage) -> Plan:
    """The one shape all three catalog verbs share.

    The request is CLONED before ``ver`` is stamped (fill-when-empty; the caller's value
    is theirs); no idempotency key is stamped, because the messages carry none — a catalog
    push is an upsert and naturally idempotent, so a key there would be ceremony.
    ``exchange`` is the caller's to set, the bare domain of the Exchange the call is meant
    for; a request that names none, or names something that is not a bare domain, is refused
    before anything is signed or sent — a refusal to send, the verdict a report with no
    routable recipient gets, not a malformed message.

    The publisher chose the Exchange, so the origin is configuration and the leg runs on
    the plain transport — the posture of the home Exchange, not of the offer-derived leg.
    """
    op = verb.op
    route = _Route(op, cfg.base_url, CATALOG_SERVICE, verb.method)
    if isinstance(message, RawBody):
        return _plan(cfg, route, message)
    sent = _stamp_ver(op, message, model=verb.model, strict_requests=cfg.strict_requests)
    _require_recipient(op, _str_field(sent, "exchange"))
    validate_request(op, sent, verb.model, cfg.validation, strict_requests=cfg.strict_requests)
    return _plan(cfg, route, sent)
