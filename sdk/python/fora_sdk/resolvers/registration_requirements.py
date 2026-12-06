"""Reading what one Exchange asks of a registration — the terms revision that
submitting one accepts, and the schema its registration_data must match — out of that
Exchange's own ``/.well-known/fora.json``. Python port of the Go oracle
(``resolvers/registrationrequirements.go``).

EVERY READ IS A FRESH FETCH, and that is the whole design. The protocol requires it in
as many words: a registering client MUST read the terms digest from a freshly fetched
manifest rather than a cached copy. A cached ENDPOINT is fine — a wrong one fails
loudly — but a cached DIGEST is not, because a client cannot detect staleness locally,
so a warm cache would make it echo a value the Exchange has already stopped accepting
and retry the same refusal until the cache expired.

That is why this is a SEPARATE face rather than a third method on the endpoint
resolver. That resolver is built out of exactly the mechanism this value may not touch
— a per-host TTL cache with single-flight coalescing on top — and it exposes no bypass.
A face that holds no document cache leaves no cache slot to reuse, which is what makes
the rule structural rather than a convention callers remember.

Not even the compiled validator is held. Memoising it is a cache, and the useful key
for one is a property of a deployment's threat model rather than of the protocol; an
application that wants it wraps this face.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from fora_sdk._deprecation import deprecated_arguments
from fora_sdk._hostref import _invalid_host
from fora_sdk.hosts import is_bare_domain
from fora_sdk.regschema import (
    RegistrationSchema,
    SchemaVerdict,
    compile_registration_schema,
)
from fora_sdk.resolvers._http import guarded_client
from fora_sdk.resolvers._urls import manifest_url, refuse_scheme_option
from fora_sdk.resolvers.documents import fetch_manifest
from fora_sdk.resolvers.errors import (
    ExchangeNotPermittedError,
    ManifestNotExchangeError,
    ManifestUnusableError,
)
from fora_sdk.wire import manifest_version_refusal

if TYPE_CHECKING:
    import ssl

    import httpx

    from fora_sdk.resolvers.wellknown import AllowFn

__all__ = [
    "RegistrationRequirements",
    "WellKnownRequirementsReader",
]


@dataclass(frozen=True)
class RegistrationRequirements:
    """What one Exchange asks of a registration.

    Both members are optional in the contract, and their absence is a normal answer
    rather than a failure: an Exchange publishing neither accepts registration data
    uninspected and records no terms acceptance.
    """

    #: The manifest's ``terms_digest``, ``None`` when the Exchange publishes none. Copy
    #: it onto ``RegisterRequest.terms_digest`` unchanged: the request signature covers
    #: the echo, and that echo is the durable record of which terms revision the
    #: operator accepted.
    terms_digest: str | None = None
    #: Validates ``registration_data`` before anything is signed. ``None`` in TWO cases
    #: — the Exchange publishes none, and it publishes one this SDK refuses — and
    #: ``verdict`` is what tells them apart. Both are deliberately the same VALUE,
    #: because the contract requires a client that cannot check locally to send anyway:
    #: a local check that cannot run must not become a local veto.
    schema: RegistrationSchema | None = None
    #: The SDK's answer for the published schema. ``NOT_PUBLISHED`` is the ordinary
    #: absent case; ``ACCEPTED`` means ``schema`` is usable; anything else names why a
    #: published schema was refused, which is worth logging and is never worth refusing
    #: the registration over.
    verdict: SchemaVerdict = "not_published"


class WellKnownRequirementsReader:
    """Read registration requirements from an Exchange's own well-known manifest.

    ``ttl`` and ``now`` are deliberately absent from the constructor: this face caches
    nothing, so it has no freshness to compute. ``http`` defaults to
    :func:`~fora_sdk.resolvers.guarded_client`, built with ``verify``. A client passed as
    ``http`` is used as given and is the caller's responsibility (AGENTS.md, "SDK code").
    """

    @deprecated_arguments("scheme")
    def __init__(
        self,
        *,
        scheme: str = "https",
        http: httpx.Client | None = None,
        allow: AllowFn | None = None,
        verify: ssl.SSLContext | None = None,
    ) -> None:
        self._scheme = scheme or "https"
        # The domain is CALLER-NAMED — an agent registers at whichever Exchange it
        # means to transact with, and that domain routinely arrives at runtime rather
        # than from configuration. That is REQUEST-DERIVED provenance, which takes the
        # SSRF-guarded transport; a fixed operator-chosen URL is what takes the plain
        # one. A client supplied as ``http`` is used as given and is the caller's
        # responsibility.
        self._http = http if http is not None else guarded_client(verify=verify)
        self._allow = allow

    def resolve_registration_requirements(self, exchange: str) -> RegistrationRequirements:
        """Fetch ``exchange``'s manifest and report what it asks of a registration.

        The answer is never served from a cache; see the module doc for why that is the
        point rather than an omission.

        Two refusals come before anything is dialled, and both are here rather than at
        the call site because they are properties of building this URL and of this
        deployment's policy, not of any one caller's plans.

        The SHAPE predicate is the contract's ``is_bare_domain``, not the routing tier's
        ``is_bare_host``. The two are kept apart deliberately and this leg is where the
        difference bites: nothing upstream has run the contract's rule, and the URL
        below is built by concatenation, so a value carrying a path or userinfo would
        choose WHAT is fetched rather than merely where from.

        The document's own version is read BEFORE any other member, which is the rule the
        contract states for every consumer of this document and not only for the face
        that reads an endpoint out of it. A layout this reader cannot classify does not
        get to supply a terms digest that a request signature then covers.

        A refused schema is never an exception: the verdict is returned alongside a
        ``None`` schema, because the contract requires a client that cannot check
        locally to send anyway and let the Exchange decide.
        """
        if not is_bare_domain(exchange):
            raise _invalid_host(exchange, "not a bare domain")
        # The deprecated ``scheme`` argument accepts https, in any letter case, or nothing
        # (removed in 2.0); any other value is refused with the allow list's own verdict,
        # undialled.
        refuse_scheme_option(self._scheme, "registration requirements", ExchangeNotPermittedError)
        if self._allow is not None and not self._allow(exchange):
            raise ExchangeNotPermittedError(f"exchange {exchange} not permitted by policy")
        # The manifest is fetched and decoded where every reader of it does that, and
        # decoded as UTF-8 exactly once: the member below is sliced out of this text
        # and re-encoded. The round trip is exact for valid UTF-8 — including a byte
        # order mark, which the schema rules refuse and which must therefore survive to
        # reach them — and invalid UTF-8 reads as an undecodable manifest rather than
        # as a schema fault.
        _fetched, body, doc = fetch_manifest(self._http, manifest_url(exchange))
        # The document version gate, before any other member is read — the contract's own
        # ordering, and the same call the sibling endpoint face makes. A document that is
        # not an object carries no ``ver``, so it is refused here as an absent one rather
        # than through a guard of its own: a body of bare ``null`` is a body with no
        # version, whatever else it is, and giving it a separate answer is what made the
        # three languages disagree about it.
        #
        # The refusal wears THIS seam's verdict, never the endpoint seam's
        # ``ManifestVersionRefusedError``. The two vocabularies are disjoint on purpose:
        # one answers whether an endpoint may be dialled, this one whether a document can
        # be read for what a registration owes.
        refusal = manifest_version_refusal(doc.get("ver") if isinstance(doc, dict) else None)
        if refusal is not None:
            raise ManifestUnusableError(str(refusal)) from refusal
        if not _describes_exchange(doc):
            raise ManifestNotExchangeError(f"host={exchange}")
        digest = doc.get("terms_digest")
        # Compiled from the bytes AS SERVED, because every cap the registration-schema
        # rules state is defined over those bytes. The member is sliced out of the body
        # rather than re-serialised from the parsed value: json.loads discards
        # whitespace and reformats numbers, and a document that minifies under the cap
        # while exceeding it on the wire would be refused by an Exchange and accepted
        # here — the two-privately-chosen-limits failure the contract's numbers exist to
        # prevent.
        raw = _raw_member(body, "account_registration", "data_schema")
        schema: RegistrationSchema | None = None
        verdict: SchemaVerdict = "not_published"
        if raw is not None:
            schema, verdict = compile_registration_schema(raw)
        return RegistrationRequirements(
            terms_digest=digest if isinstance(digest, str) else None,
            schema=schema,
            verdict=verdict,
        )


def _describes_exchange(doc: dict[str, Any]) -> bool:
    """proto-JSON renders an enum as its name or its number, so both are accepted. An
    absent or unrecognised role is not an Exchange."""
    role = doc.get("role")
    return role in {"ROLE_EXCHANGE", 2}  # two distinct wire forms


_DECODER = json.JSONDecoder()
#: RFC 8259 whitespace, and nothing wider — the same four bytes the blank-schema rule
#: counts.
_WS = " \t\r\n"


def _raw_member(body: str, *path: str) -> bytes | None:
    """Return the EXACT served bytes of a nested object member, or ``None`` when any
    step of the path is absent.

    ``body`` has already parsed as JSON when this runs, so the walk below is over
    known-well-formed input and needs no error path — it returns ``None`` for anything
    it cannot walk, and the caller reads that as "no schema published", which is the
    safe direction.

    Value extents come from ``JSONDecoder.raw_decode`` rather than a hand-rolled
    skipper: it already knows where every JSON value ends, and a second implementation
    of that is a second place to get strings and escapes wrong.
    """
    start = 0
    for step, key in enumerate(path):
        found = _member_extent(body, start, key)
        if found is None:
            return None
        if step == len(path) - 1:
            return body[found[0] : found[1]].encode("utf-8")
        start = found[0]
    return None


def _member_extent(body: str, start: int, key: str) -> tuple[int, int] | None:
    """Find ``key`` in the object beginning at ``start`` and return the ``[start, end)``
    of its VALUE."""
    i = _skip_ws(body, start)
    if i >= len(body) or body[i] != "{":
        return None
    i = _skip_ws(body, i + 1)
    if i < len(body) and body[i] == "}":
        return None
    while True:
        member = _member_at(body, i)
        if member is None:
            return None
        name, value_start, value_end = member
        if name == key:
            return value_start, value_end
        i = _skip_ws(body, value_end)
        if i < len(body) and body[i] == ",":
            i = _skip_ws(body, i + 1)
            continue
        return None


def _member_at(body: str, i: int) -> tuple[str, int, int] | None:
    """The member name and the ``[start, end)`` of the value of the ``"name": value`` pair
    that begins at ``i``, or ``None`` when what is there is not one."""
    try:
        name, i = _DECODER.raw_decode(body, i)
    except ValueError:
        return None
    if not isinstance(name, str):
        return None
    i = _skip_ws(body, i)
    if i >= len(body) or body[i] != ":":
        return None
    value_start = _skip_ws(body, i + 1)
    try:
        _, value_end = _DECODER.raw_decode(body, value_start)
    except ValueError:
        return None
    return name, value_start, value_end


def _skip_ws(body: str, i: int) -> int:
    while i < len(body) and body[i] in _WS:
        i += 1
    return i
