"""The verdicts of the license-term and resource-entry checks (see :mod:`fora_sdk.licenseterm`)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class RuleViolation:
    """One reason an entry or a term would be refused.

    ``rule`` is the rule id (an ingest-tier id above, a cross-field CEL id, or
    ``field.<pydantic error type>`` for a field-level refusal — the field-level ids
    are language-local); ``path`` is the snake_case proto-JSON field path relative
    to the checked message; ``token`` is the offending value when the rule is about
    one token, else ``""``.
    """

    rule: str
    path: str
    token: str
    message: str


@dataclass(frozen=True)
class RuleWarning:
    """One non-fatal finding; ``message`` is the exact wire string of the warning."""

    rule: str
    path: str
    token: str
    message: str


@dataclass(frozen=True)
class TermVerdict:
    """What :func:`validate_license_term` reports for one term.

    Every check but the disjointness one reads the term as already canonical; that one
    folds what it compares, so it is correct on a term as authored too.
    """

    violation: RuleViolation | None
    warnings: list[RuleWarning] = field(default_factory=list)

    @property
    def reason(self) -> str:
        """The reason token of the verdict: ``rule_violation`` when the term carries a
        violation, ``""`` when it does not."""
        return "rule_violation" if self.violation is not None else ""


@dataclass(frozen=True)
class EntryVerdict:
    """What :func:`validate_resource_entry` reports: both tiers, wire tier first."""

    violations: list[RuleViolation] = field(default_factory=list)
    warnings: list[RuleWarning] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True when the entry carries no violation. Warnings do not fail it."""
        return not self.violations

    @property
    def reason(self) -> str:
        """The reason token of the verdict: ``rule_violation`` when the entry carries a
        violation, ``""`` when it carries none."""
        return "" if self.ok else "rule_violation"
