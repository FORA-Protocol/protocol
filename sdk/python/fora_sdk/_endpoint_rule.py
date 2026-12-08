"""The endpoint rule: whether an endpoint may be sent a signed call, given the host that
named it.

Pure — no IO — so both the resolver that reads an endpoint out of a manifest and the client
that re-checks an injected resolver's answer share one statement of it.

Module-private by name: it is the SDK's own rule, not a face a consumer composes, so it
carries no cross-language parity entry.
"""

from __future__ import annotations

from fora_sdk._hostref import _parse_ref, anchored_parsed
from fora_sdk.refusal import RefusalError


def _refused(message: str) -> RefusalError:
    return RefusalError("endpoint_refused", message)


def endpoint_refusal(host: str, endpoint: str) -> RefusalError | None:
    """Why an endpoint a manifest advertises may not be handed back, as a
    :class:`~fora_sdk.RefusalError` with the token ``endpoint_refused``, or None when it
    may.

    The manifest that named this endpoint is served by the very host the call is
    bound for, so the endpoint is only as trustworthy as that host. An Exchange may
    advertise itself or a subdomain of itself, on the same port, and nothing else —
    a dial-time address guard has no objection to an unrelated PUBLIC host, so
    nothing below this catches one.

    Userinfo is refused for a different reason with the same shape: the host
    comparison reads the authority's host and ignores any ``user:password`` before
    it, so an endpoint carrying credentials would pass the host check and then have
    the HTTP client stamp an Authorization header the SDK never chose, on a leg that
    already carries the caller's own signature.

    It lives in ONE place because it has two callers, and they check the same value for
    different reasons. The resolver checks what a manifest advertised, because that is a
    property of reading an endpoint out of a manifest. The client re-checks whatever its
    endpoint resolver handed back, because that resolver is an injectable seam and this SDK
    cannot make a signed call conditional on a stranger's implementation having remembered
    the rule. Stated twice it drifts, and a half-mirrored version of this rule is how a
    signed call ends up carrying credentials the SDK never chose. The Go oracle keeps it in
    a shared internal package for exactly this reason.

    Both halves are decided over ONE reading of the reference, by the shared parse
    in :mod:`fora_sdk._hostref`. That is not tidiness: a value naming no scheme is a
    URL to one parser and a path to another, and the two answers put a credential on
    opposite sides of the check — ``u:p@exchange.example`` is where they part.
    """
    try:
        advertised = _parse_ref(endpoint)
    except ValueError as exc:
        # The error already names the reference, with any credential redacted.
        # Echoing the raw endpoint alongside it would put the credential straight
        # back — which is what happened when this branch moved ahead of the userinfo
        # refusal below.
        return _refused(f"host={host!r}: {exc}")
    if advertised.has_userinfo:
        # Deliberately does not echo the endpoint: it carries the credential.
        return _refused(f"host={host!r} advertises an endpoint carrying userinfo")
    try:
        served = _parse_ref(host)
    except ValueError as exc:
        return _refused(f"the serving host is unusable: {exc}")
    if not anchored_parsed(served, advertised):
        return _refused(f"host={host!r} advertises endpoint {endpoint!r} on a different host")
    return None
