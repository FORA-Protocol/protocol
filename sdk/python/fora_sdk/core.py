"""sdk/python/fora_sdk/core — the transport-neutral L2 core.

Mirror of sdk/go/core, translated to idiomatic Python. It imposes NOTHING beyond
Python's stdlib + cryptography: NO framework (no httpx, no FastAPI/Starlette). The
framework bindings (fora_sdk.signing_transport) depend one-directionally on this core,
never the reverse. The core is stateless — the key resolver and clock are injected.

It carries three things:

  * the offer Verifier that splits received offers into {verified, rejected} by
    ed25519-verifying the canonical offer signature: RFC 8785 JCS over its canonical
    proto-JSON with signature/signature_algorithm cleared (docs/design-history.md,
    "Canonical signing: JCS over proto-JSON")::

        signed_payload = JCS(protojson(offer with sig+alg cleared))

    so the core reproduces the exact signed bytes without a protobuf binary codec;

  * the VerifiedOffer guard (a frozen dataclass the API mints only here; see its
    docstring) + the .unsafe() escape on a RejectedOffer;

  * re-exported from fora_sdk._acceptance_jcs, the JCS acceptance canonicalizer +
    sign/verify, re-pinned off the old L1 proto-binary form onto the SAME
    JCS(protojson(...)) canonicalization the offer signature uses.

Never hand-roll canonicalization — the core composes the vetted ``rfc8785`` JCS
library and ``cryptography``.
"""

from __future__ import annotations

import copy
import enum
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, NamedTuple

import rfc8785

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ._acceptance_jcs import (
    ACCEPTANCE_SIGNATURE_ALGORITHM,
    jcs_acceptance_payload,
    jcs_request_acceptance_payload,
    sign_offer_acceptance_jcs,
    sign_request_acceptance_jcs,
    verify_offer_acceptance_jcs,
    verify_request_acceptance_jcs,
)
from ._hex import hex_bytes
from .money import check_metered_estimate, check_offer_terms_unpriced
from .refusal import refusal_reason

#: The public names: the module's own, and the acceptance signing it re-exports from
#: fora_sdk._acceptance_jcs.
__all__ = [
    "ACCEPTANCE_SIGNATURE_ALGORITHM",
    "OFFER_SIGNATURE_ALGORITHM",
    "DiscoveryResult",
    "Mode",
    "OfferGroupResult",
    "OfferKeyResolver",
    "RejectedOffer",
    "Result",
    "StaticOfferKeyResolver",
    "VerifiedOffer",
    "Verifier",
    "canonical_offer_payload",
    "jcs_acceptance_payload",
    "jcs_request_acceptance_payload",
    "sign_offer_acceptance_jcs",
    "sign_offer_jcs",
    "sign_request_acceptance_jcs",
    "verify_offer_acceptance_jcs",
    "verify_request_acceptance_jcs",
]

# OFFER_SIGNATURE_ALGORITHM — the JOSE/JWA algorithm identifier advertised on signed
# offers. Always EdDSA for Ed25519 (mirror the Go constant).
OFFER_SIGNATURE_ALGORITHM = "EdDSA"


class Mode(enum.Enum):
    """Offer-verification strictness.

    STRICT (the default) is fail-closed: an offer that does not verify against the
    exchange's offer-signing key lands in ``rejected`` and cannot reach execute. OFF
    is the single, loud, named opt-out — it surfaces every offer as verified WITHOUT
    checking a signature.
    """

    STRICT = "strict"
    OFF = "off"


class OfferKeyResolver:
    """Resolve an exchange identity to its raw 32-byte Ed25519 offer-signing key.

    Injected — the core owns no key state. ``resolve`` returns None when no key is
    known for the exchange (→ fail-closed reject under STRICT). This is the offer
    face of the same resolver seam the request-signature face resolves through.
    """

    def resolve(self, exchange: str) -> bytes | None:  # pragma: no cover - protocol
        raise NotImplementedError


class StaticOfferKeyResolver(OfferKeyResolver):
    """Serve offer-signing keys from an in-memory map — for preloaded sets and tests."""

    def __init__(self, keys: dict[str, bytes] | None = None) -> None:
        self._keys: dict[str, bytes] = dict(keys or {})

    def resolve(self, exchange: str) -> bytes | None:
        return self._keys.get(exchange)


# _VERIFIED_TOKEN is the module-private construction token, the Python analogue of the Go
# unexported-field guard. It is passed only by this module's mint (_mint_verified and
# RejectedOffer.unsafe) and is cleared from every VerifiedOffer once checked, so neither
# dataclasses.replace nor a reused token can build one.
_VERIFIED_TOKEN = object()


@dataclass(frozen=True)
class VerifiedOffer:
    """An offer that passed the core's fail-closed verification — or was surfaced
    under mode OFF / RejectedOffer.unsafe().

    Construction requires the module-private ``_token``; ``__post_init__`` refuses any
    other value and then clears it, so the API mints one only here: a direct call, a reused
    token and ``dataclasses.replace`` are all refused.

    It holds its own deep copy of the offer it was minted from, and reading ``offer``
    returns a deep copy of that, so neither the offer the caller passed in nor one it reads
    out can change what a purchase sends.
    """

    offer: Any
    _token: Any = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._token is not _VERIFIED_TOKEN:
            raise TypeError(
                "VerifiedOffer cannot be constructed directly; it is minted only by "
                "the core Verifier or RejectedOffer.unsafe()",
            )
        object.__setattr__(self, "_token", None)
        object.__setattr__(self, "offer", copy.deepcopy(object.__getattribute__(self, "offer")))

    def __getattribute__(self, name: str) -> Any:
        value = object.__getattribute__(self, name)
        return copy.deepcopy(value) if name == "offer" else value


class _Refusal(NamedTuple):
    """Why an offer failed: the message and, when the vocabulary names it, the reason token."""

    reason: str
    token: str = ""


@dataclass(frozen=True)
class RejectedOffer:
    """An offer the Verifier could NOT accept: the wrapped offer + the reason.

    VISIBLE (the app learns which offers failed and why) but not directly
    executable. Acting on it requires the explicit ``.unsafe()`` escape.
    """

    offer: Any
    reason: str
    #: The shared reason token (``sdk/parity/reasons.json``) of the refusal, or ``""`` when
    #: the refusal is not one the vocabulary names.
    token: str = ""

    def unsafe(self) -> VerifiedOffer:
        """The single, audit-visible escape hatch: mint an executable VerifiedOffer."""
        return VerifiedOffer(self.offer, _VERIFIED_TOKEN)


@dataclass(frozen=True)
class Result:
    """The fail-closed {verified, rejected} contract (mirror sdk/go core.Result)."""

    verified: list[VerifiedOffer] = field(default_factory=list)
    rejected: list[RejectedOffer] = field(default_factory=list)


# ---------------------------------------------------------------------------
# The shape both discovery verbs return.
#
# A discovery call is per-URI: an agent asks about several resources at once and the
# answer comes back grouped, one group per requested URI, each either carrying offers
# or carrying a typed reason it carries none. A flat list cannot express that. It has
# nowhere to put the reason, and a refused URI vanishes entirely — its group holds no
# offer, so nothing survives to say which resource was refused or why.
#
# That distinction is the point of the vocabulary: "not in the catalogue" means give up,
# "temporarily unavailable" means retry later, and "content blocked" means never retry.
# Flattened, all three read as "found nothing".
#
# The fail-closed {verified, rejected} split is preserved inside each group, through the
# same Verifier — not a second verification path.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OfferGroupResult:
    """One requested URI's answer (mirror sdk/go core.OfferGroupResult).

    ``absence_reason`` is ``None`` when the responder stated no reason — a legitimate
    answer, not an omission: where the existence of a resource must itself stay hidden,
    a responder MAY withhold the reason rather than confirm the resource exists. The Go
    oracle keeps a pointer to tell that apart from the unspecified enum value; here the
    generated enums carry no ``*_UNSPECIFIED`` member at all, so a present value is
    always a real reason and ``None`` is the only way to say nothing.
    """

    uri: str = ""
    result: Result = field(default_factory=Result)
    absence_reason: str | None = None
    discovery_method: str | None = None
    #: The restriction axes that drove a convenience pre-filter, when the absence reason
    #: is a restriction filter. Advisory diagnostics, not an enforcement verdict — but
    #: they tell an agent which axis to vary on a retry.
    restriction_filters: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class DiscoveryResult:
    """What discover and resolve return (mirror sdk/go core.DiscoveryResult)."""

    #: One entry per requested URI, in the order the responder returned.
    groups: list[OfferGroupResult] = field(default_factory=list)
    #: Why the CALL as a whole yielded nothing. Set only on that path — when any group
    #: carries offers it stays ``None``, and the per-URI causes ride on each group
    #: instead. Only a Broker resolve can set it: an Exchange's own discovery response
    #: has no whole-call reason field.
    absence_reason: str | None = None
    #: Canonical domain of the responding Exchange. Empty from a Broker resolve, whose
    #: response names no single Exchange — each offer carries its own issuing domain.
    exchange: str = ""
    #: The caller's rate-limit standing, when the responder reported it, so an agent can
    #: throttle before a fan-out meets a hard limit. ``None`` from a Broker resolve.
    rate_limit: dict[str, Any] | None = None

    def verified(self) -> list[VerifiedOffer]:
        """Every verified offer across all groups, for a caller that does not care which
        URI an offer answers.

        A convenience over ``groups``, never a substitute. A URI that was REFUSED
        contributes nothing here — it has no offer to contribute — so a caller reading
        only this cannot tell a refusal from a resource it never asked about. That is
        exactly the information ``groups`` exists to keep.
        """
        return [offer for group in self.groups for offer in group.result.verified]

    def rejected(self) -> list[RejectedOffer]:
        """Every rejected offer across all groups, with the reason each failed. The same
        caveat as :meth:`verified` applies: a URI that yielded no offers at all is not a
        rejection and appears only in ``groups``."""
        return [offer for group in self.groups for offer in group.result.rejected]


def _mint_verified(offer: Any) -> VerifiedOffer:
    return VerifiedOffer(offer, _VERIFIED_TOKEN)


def _str_or(value: Any, fallback: str | None) -> Any:
    """A wire string, or the fallback. A responder that sent the wrong JSON type for an
    enum or a URI has said nothing usable, and reading it as its own text would put an
    unvalidated value where a typed reason belongs."""
    return value if isinstance(value, str) else fallback


def _str_list(value: Any) -> list[str]:
    """The string members of a wire array; anything else contributes nothing."""
    if not isinstance(value, list):
        return []
    return [v for v in value if isinstance(v, str)]


def canonical_offer_payload(offer: dict[str, Any]) -> bytes:
    """Reproduce the offer's signed bytes: clear signature + signature_algorithm from
    the canonical proto-JSON, then apply RFC 8785 JCS.

    MUST stay byte-identical to the Go oracle (helpers.CanonicalOfferBytes). The
    offer is already canonical proto-JSON (snake_case, enums-as-names,
    omit-unpopulated) — the core only clears the two signature keys and re-JCS-es.
    """
    stripped = {k: v for k, v in offer.items() if k not in ("signature", "signature_algorithm")}
    return rfc8785.dumps(stripped)


def sign_offer_jcs(*, seed: bytes, offer: dict[str, Any]) -> tuple[str, str]:
    """Sign an offer's canonical payload; return ``(hex_signature, "EdDSA")``.

    REUSES :func:`canonical_offer_payload` (the verify-side byte source of truth) —
    JCS over the offer with signature/signature_algorithm cleared — never a
    re-derived canonicalization. Ed25519 is deterministic (RFC 8032), so the hex
    signature is byte-identical to the Go oracle (``helpers.SignOffer``). The offer
    must already be canonical proto-JSON (snake_case, enums-as-names,
    omit-unpopulated), as the verify face requires.

    Raises ``ValueError`` for an offer whose term carries pricing: an offer states its
    price once, in ``Offer.pricing``, so a priced term is an offer built wrong and a
    signature over it would only be refused by every verifier (Go
    ``helpers.ErrOfferTermPriced``).
    """
    check_offer_terms_unpriced(offer)
    payload = canonical_offer_payload(offer)
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    return priv.sign(payload).hex(), OFFER_SIGNATURE_ALGORITHM


class Verifier:
    """Per-offer authenticity + freshness check over JCS(protojson(offer)), keyed
    through the injected resolver.

    PURE apart from the resolver IO — no state, no clock beyond the injected ``now``
    (unix seconds). Transport-neutral: any consumer composes it directly.
    """

    def __init__(
        self,
        *,
        mode: Mode,
        resolver: OfferKeyResolver,
        now: Callable[[], int],
    ) -> None:
        self._mode = mode
        self._resolver = resolver
        self._now = now

    def sort(self, offers: Sequence[Any]) -> Result:
        """Split offers into verified and rejected per the configured mode.

        Under OFF every offer is surfaced verified with no check. Under STRICT each
        offer is verified against its resolved exchange key and its expiry — a
        failure of either lands it in ``rejected`` with the reason.
        """
        verified: list[VerifiedOffer] = []
        rejected: list[RejectedOffer] = []
        for offer in offers:
            # The copy is what is checked and what the VerifiedOffer is minted from, so the
            # caller's own offer can change during the check without changing what was
            # verified.
            held = copy.deepcopy(offer)
            if self._mode is Mode.OFF:
                verified.append(_mint_verified(held))
                continue
            refusal = self._check(held)
            if refusal is None:
                verified.append(_mint_verified(held))
            else:
                rejected.append(RejectedOffer(offer, refusal.reason, refusal.token))
        return Result(verified=verified, rejected=rejected)

    def sort_groups(self, groups: Sequence[Any]) -> list[OfferGroupResult]:
        """Verify every group's offers through THIS Verifier, preserving each group's URI
        and its typed reasons (mirror sdk/go ``Verifier.SortGroups``).

        One Verifier sorts every group deliberately: it is stateless apart from the
        injected resolver and clock, so a fresh one per group would mean N resolver
        caches and N clock readings for a single logical answer.

        A non-object element is SKIPPED rather than surfaced as an empty URI: it is not a
        group with no offers, it is nothing at all, and inventing an answer the responder
        never gave is worse than dropping a malformed one.
        """
        out: list[OfferGroupResult] = []
        for group in groups:
            if not isinstance(group, dict):
                continue
            offers = group.get("offers")
            out.append(
                OfferGroupResult(
                    uri=_str_or(group.get("uri"), ""),
                    result=self.sort(offers if isinstance(offers, list) else []),
                    absence_reason=_str_or(group.get("absence_reason"), None),
                    discovery_method=_str_or(group.get("discovery_method"), None),
                    restriction_filters=_str_list(group.get("restriction_filters")),
                ),
            )
        return out

    def _check(self, offer: Any) -> _Refusal | None:
        if not isinstance(offer, dict):
            return _Refusal("offer is not an object")
        if (refusal := self._signature_refusal(offer)) is not None:
            return refusal
        return self._terms_refusal(offer)

    def _signature_refusal(self, offer: dict[str, Any]) -> _Refusal | None:
        exchange = offer.get("exchange")
        exchange_str = exchange if isinstance(exchange, str) else ""
        # A resolver that RAISES rejects this offer and nothing else. The shipped
        # resolvers raise on a network failure, and on a Broker fan-out the exchange comes
        # off a relayed offer — so one Exchange whose key endpoint hangs would otherwise
        # deny the agent every offer in the response, as an untyped exception out of a call
        # that promises a typed one. Go returns the resolver's error as this offer's
        # rejection reason and moves on.
        try:
            pub = self._resolver.resolve(exchange_str)
        except Exception as exc:  # an injected resolver may raise anything
            return _Refusal(f"no offer-signing key for exchange {exchange_str!r}: {exc}")
        if pub is None:
            return _Refusal(f"no offer-signing key for exchange {exchange_str!r}")

        sig_hex = offer.get("signature")
        if not isinstance(sig_hex, str):
            return _Refusal("offer signature is missing")
        sig = hex_bytes(sig_hex)
        if sig is None:
            return _Refusal("offer signature is not valid hex", "bad_signature_hex")

        payload = canonical_offer_payload(offer)
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, payload)
        except (InvalidSignature, ValueError):
            return _Refusal("offer signature invalid", "offer_signature_invalid")
        return None

    def _terms_refusal(self, offer: dict[str, Any]) -> _Refusal | None:
        if self._expired(offer):
            return _Refusal("offer expires_at is in the past", "offer_expired")
        # An offer states its price once, in Offer.pricing; a term carrying a second
        # copy could disagree with it (fora.proto Offer).
        try:
            check_offer_terms_unpriced(offer)
        except ValueError as exc:
            return _Refusal(str(exc), refusal_reason(exc))
        # A metered offer may state no estimate, but one it states is positive: a zero
        # estimate would fix a ceiling of nothing (fora.proto Offer).
        try:
            check_metered_estimate(offer)
        except ValueError as exc:
            return _Refusal(str(exc), refusal_reason(exc))
        return None

    def _expired(self, offer: dict[str, Any]) -> bool:
        # Fail-closed, mirroring the Go oracle (core.Verifier.expired): an offer
        # with no expires_at, or one whose expires_at cannot be parsed, is EXPIRED
        # — FORA offers are minted now+TTL, so a missing/broken bound is malformed
        # bearer state, never an eternal grant.
        expires_at = offer.get("expires_at")
        if not isinstance(expires_at, str):
            return True
        try:
            # Python 3.11+ fromisoformat parses the trailing "Z" (UTC) directly.
            when = datetime.fromisoformat(expires_at)
        except ValueError:
            return True
        if when.tzinfo is None:
            # An offset-less RFC 3339 instant is UTC on the wire (protobuf
            # Timestamp.AsTime() is always UTC); naive .timestamp() would read
            # it as host-LOCAL time — invisible on UTC CI, wrong elsewhere.
            when = when.replace(tzinfo=UTC)
        return when.timestamp() < self._now()
