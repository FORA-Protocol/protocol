"""Symbol-level API-surface parity gate (go oracle -> python + ts).

The corpus-contract gate (scripts/gates/gate-corpus-contract.sh) locks the
BYTES of vectored behaviors but is blind to a MISSING SYMBOL — that is exactly how
the TS SDK once shipped without ``CachedOfferKeyResolver`` / ``SigningTransport``: no
byte diverged because the face simply was not there. This gate closes that hole from
the symbol side.

Go is the oracle. Every exported Go symbol under
``sdk/go/{helpers,resolvers,core,connect,connectserver,profiles/music,helperstest}`` must be, in
``sdk/parity/symbol-map.json``, EITHER

  * a ``symbols`` entry — mapped to the public Python and/or TS name (or null where a
    language exposes no public symbol of that name), OR
  * a ``go_exclusions`` entry — a Go-idiomatic symbol with a written reason it has no
    1:1 cross-language public face.

The gate then asserts four properties:

  (i)   PRESENCE     — every non-null mapped python/ts name is actually present in the
                       live surface (a renamed/removed face fails CI).
  (ii)  COMPLETENESS — every live Go public symbol is a map key or an exclusion (a NEW
                       unmapped Go symbol fails CI — the map cannot silently omit).
  (iii) SHRINK-ONLY  — the allowlist of deliberate divergences only ever DECREASES;
                       full divergences (both null) are backed by a DECISION bullet in
                       the parity matrix, partial gaps (one-sided null) by an inline
                       allowlist_reason naming a tracked follow-up.
  (iv)  NON-VACUITY  — a symbol present in ONE language but null in the other with NO
                       allowlist_reason is an UNDOCUMENTED gap and fails CI. Presence
                       only asserts non-null names, so a bare null is invisible to it;
                       this property forces every gap to be RESOLVED (name filled) or
                       DOCUMENTED (reason). BOTH directions are held at hard zero.

The Go surface is read with ``go doc``; the TS surface is read by scanning every module
listed in ``sdk/ts/package.json`` ``exports`` for BOTH inline
``export function/const/class/interface/type/enum`` declarations AND ``export {...}``
re-exports — a barrel-only scan would miss inline faces like ``createSigningTransport``,
the exact class of symbol this gate exists to catch.

TS object factories carry the create* prefix and value generators the generate* prefix
(Go NewX stays idiomatic); sdk/parity/symbol-map.json holds the mapped names.
"""

from __future__ import annotations

import inspect
import re
import shutil
import subprocess

from harness.api_surface import (
    BASELINE_ALLOWLIST,
    BASELINE_PY_ONLY_GAP,
    ParityMap,
    completeness_failures,
    enumerate_python,
    enumerate_ts,
    go_available,
    load_map,
    presence_failures,
    scan_ts_module_text,
    staleness_failures,
    undocumented_gaps,
)
from harness.corpus import PARITY_MATRIX, REPO_ROOT

import fora_sdk
from fora_sdk import client, resolvers
from fora_sdk import sync as blocking

_GO_PACKAGES = (
    "helpers",
    "resolvers",
    "core",
    "connect",
    "connectserver",
    "profiles/music",
    "helperstest",
)


_SECTION_RE = re.compile(r"^(CONSTANTS|VARIABLES|FUNCTIONS|TYPES)\s*$")


_TOP_FUNC_RE = re.compile(r"^func ([A-Z][A-Za-z0-9_]*)\(")


_TOP_TYPE_RE = re.compile(r"^type ([A-Z][A-Za-z0-9_]*)\b")


_TOP_CONST_RE = re.compile(r"^const ([A-Z][A-Za-z0-9_]*)\b")


_TOP_VAR_RE = re.compile(r"^var ([A-Z][A-Za-z0-9_]*)\b")


_GROUP_OPEN_RE = re.compile(r"^(const|var) \($")


# A group member, which go doc renders tab-indented. The trailing name may stand ALONE:
# after the first line of an iota run every later constant is written as just its name, so
# requiring a following token missed all but the first member of every enum-like type.
_GROUP_ENTRY_RE = re.compile(r"^\t([A-Z][A-Za-z0-9_]*)(?:\s|$)")


def _declared_name(section: str | None, line: str) -> str | None:
    """The exported name a ``go doc`` line outside a group declares in ``section``, if any."""
    if section in ("CONSTANTS", "VARIABLES"):
        match = _TOP_CONST_RE.match(line) or _TOP_VAR_RE.match(line)
    elif section == "FUNCTIONS":
        match = _TOP_FUNC_RE.match(line)
    elif section == "TYPES":
        match = _TOP_TYPE_RE.match(line) or _TOP_FUNC_RE.match(line)
    else:
        match = None
    return str(match.group(1)) if match else None


def _parse_go_doc(text: str) -> set[str]:
    """Extract exported top-level symbol names from ``go doc -all`` output.

    Grouped ``const (...)`` / ``var (...)`` blocks are expanded (plain ``go doc``
    truncates them with ``...``). Methods (``func (recv T) M``) are NOT captured — they
    are part of their type, matching the top-level surface.

    A const group is expanded WHEREVER it appears, and that is the part this originally got
    wrong. ``go doc`` renders the constants of an enum-like type under that type, inside
    TYPES rather than CONSTANTS, so a parser that only opened groups under CONSTANTS could
    not see them: 46 exported members across the five packages — every CallErrorKind, every
    FetchFailure, every AudienceVerdict, both core Modes — were outside the surface this
    gate compares, and the gate exists precisely to refuse an export that is neither mapped
    nor excluded.
    """
    syms: set[str] = set()
    section: str | None = None
    in_group = False
    for line in text.splitlines():
        m = _SECTION_RE.match(line)
        if m:
            section = str(m.group(1))
            in_group = False
            continue
        # A group is expanded in ANY section — see the docstring. Checked before the
        # per-section branches, because the group's own members are what matter and the
        # section only says where go doc chose to render them.
        if _GROUP_OPEN_RE.match(line):
            in_group = True
            continue
        if in_group:
            if line == ")":
                in_group = False
                continue
            gm = _GROUP_ENTRY_RE.match(line)
            if gm:
                syms.add(gm.group(1))
            continue
        name = _declared_name(section, line)
        if name:
            syms.add(name)
    return syms


def enumerate_go() -> dict[str, str]:
    """pkg-qualified -> bare name for every exported symbol in the SDK Go packages."""
    go_bin = shutil.which("go")
    assert go_bin is not None  # callers gate on go_available()
    out: dict[str, str] = {}
    for pkg in _GO_PACKAGES:
        proc = subprocess.run(  # noqa: S603 — fixed argv, resolved `go` binary, repo-local package path
            [go_bin, "doc", "-all", f"./sdk/go/{pkg}"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        for name in _parse_go_doc(proc.stdout):
            out[f"{pkg}.{name}"] = name
    return out


# --------------------------------------------------------------------------- #
# (ii) COMPLETENESS — needs the Go toolchain
# --------------------------------------------------------------------------- #
def _require_go(half: str) -> None:
    """Fail when the Go oracle cannot be enumerated.

    Without `go` on PATH neither half can run, and the whole point of this file is that
    the Go surface is the oracle, so a missing toolchain is a failure and never a skip.
    scripts/peer-suites.sh python puts the pinned toolchain in the container.
    """
    assert go_available(), (
        f"`go` is not on PATH, so the {half} half of the API-parity gate cannot enumerate "
        "the Go oracle surface; run scripts/peer-suites.sh python"
    )


def test_every_go_public_symbol_is_mapped_or_excluded() -> None:
    _require_go("COMPLETENESS")
    parity_map = load_map()
    failures = completeness_failures(enumerate_go(), parity_map)
    assert not failures, "unmapped Go public symbols:\n  " + "\n  ".join(failures)


def test_no_map_entry_outlives_its_go_symbol() -> None:
    _require_go("STALENESS")
    parity_map = load_map()
    failures = staleness_failures(enumerate_go(), parity_map)
    assert not failures, "stale symbol-map entries:\n  " + "\n  ".join(failures)


# --------------------------------------------------------------------------- #
# (i) PRESENCE — Python + TS surfaces only (no Go toolchain needed)
# --------------------------------------------------------------------------- #
def test_mapped_symbols_present_in_python_and_ts() -> None:
    parity_map = load_map()
    failures = presence_failures(parity_map["symbols"], enumerate_python(), enumerate_ts())
    assert not failures, "mapped symbols missing from the live surface:\n  " + "\n  ".join(failures)


# --------------------------------------------------------------------------- #
# (iv) SHRINK-ONLY allowlist
# --------------------------------------------------------------------------- #
def test_allowlist_is_shrink_only_and_decision_backed() -> None:
    parity_map = load_map()
    matrix = PARITY_MATRIX.read_text(encoding="utf-8")
    allowlisted = {k: v for k, v in parity_map["symbols"].items() if v.get("allowlist_reason")}

    assert len(allowlisted) <= BASELINE_ALLOWLIST, (
        f"allowlist grew to {len(allowlisted)} > baseline {BASELINE_ALLOWLIST}. The "
        "allowlist is SHRINK-ONLY: map the symbol or record a DECISION, never raise "
        "the baseline to make the gate green."
    )
    assert "DECISION" in matrix, "parity matrix carries no DECISION bullets"

    for key, entry in allowlisted.items():
        py = entry.get("python")
        ts = entry.get("ts")
        if py is None and ts is None:
            # FULL divergence — neither language exposes the face. Must be a RECORDED
            # matrix DECISION, reached via decision_anchor, not a silent gap.
            anchor = entry.get("decision_anchor")
            assert anchor, f"{key}: full-divergence allowlist entry lacks a decision_anchor"
            assert anchor in matrix, (
                f"{key}: decision_anchor {anchor!r} not found in docs/sdk-parity-matrix.md — "
                "an allowlisted full divergence must be a RECORDED decision, not a silent gap"
            )
        else:
            # PARTIAL gap — one language has the face, the other is genuinely absent. A
            # tracked follow-up documented inline by a non-empty allowlist_reason (no
            # matrix DECISION yet; the reason names why the face is one-sided).
            reason = entry.get("allowlist_reason")
            assert isinstance(reason, str) and reason.strip(), (
                f"{key}: partial-gap allowlist entry needs a non-empty allowlist_reason "
                "naming the one-sided divergence"
            )


def test_map_entries_are_structurally_sound() -> None:
    parity_map = load_map()
    for key, entry in parity_map["symbols"].items():
        for field in ("python", "ts", "allowlist_reason"):
            assert field in entry, f"{key}: symbol entry missing required field {field!r}"
        if entry["allowlist_reason"] is None:
            # a plain mapping must map at least one language, else it is really an exclusion
            assert entry["python"] is not None or entry["ts"] is not None, (
                f"{key}: mapped to neither Python nor TS and not allowlisted — belongs "
                "in go_exclusions with a reason"
            )


# --------------------------------------------------------------------------- #
# (v) NON-VACUITY — every gap is RESOLVED or DOCUMENTED (no silent nulls)
# --------------------------------------------------------------------------- #
def test_every_gap_is_resolved_or_documented() -> None:
    """A one-sided null with no allowlist_reason is an UNDOCUMENTED gap — forbidden.

    Without this, the PRESENCE check silently accepts every ``ts: null`` /
    ``python: null`` entry that lacks a reason, because presence only asserts NON-null
    names. That is how a real missing face ships GREEN. This is the assertion that makes
    the gate non-vacuous.

    TS direction (python present, ts null): HARD zero — every real TS face is now in
    ``sdk/ts/package.json`` exports (money / idempotency / scopes / hashurl / wire /
    core.window / verify-multisig-request / verify-request), including the UnknownKey
    error class that completed the resolver error taxonomy in all three languages.

    That is a claim about the SYMBOL, not about reachability. This gate reads the
    development-time manifest; whether a consumer can actually import the module holding
    the symbol depends on the repo-root ``package.json``, which is the map that ships.
    Several of the modules named above are still unreachable there. See
    ``test_ts_package_exports.py``, which owns that half and tracks the remainder.

    Python direction (ts present, python null): HARD zero (BASELINE_PY_ONLY_GAP = 0) —
    the original 19 gaps were each resolved (Python face exported) or documented
    (per-entry allowlist_reason), so a NEW undocumented one cannot slip in green.
    """
    symbols = load_map()["symbols"]
    ts_gaps, py_gaps = undocumented_gaps(symbols)

    assert not ts_gaps, (
        "undocumented Python-present / TS-null gaps — the presence check SKIPS these, so "
        "each is a silently-accepted TS gap. Resolve the TS face (add its module to "
        "package.json exports and map the name) or add an allowlist_reason:\n  "
        + "\n  ".join(ts_gaps)
    )
    assert len(py_gaps) <= BASELINE_PY_ONLY_GAP, (
        f"TS-present / Python-null gaps grew to {len(py_gaps)} > baseline "
        f"{BASELINE_PY_ONLY_GAP}. This ratchet is SHRINK-ONLY: resolve the Python face or "
        "document the divergence — never raise the baseline to make the gate green.\n  "
        + "\n  ".join(py_gaps)
    )


# --------------------------------------------------------------------------- #
# (iii)+(v) GUARD-THE-GUARD — prove the enumerator + gate actually BITE
# --------------------------------------------------------------------------- #
def test_non_vacuity_check_bites_on_an_undocumented_null_pure() -> None:
    """An undocumented one-sided null MUST be caught in BOTH directions (guard-the-guard).

    Pure in-test simulation. If ``undocumented_gaps`` regresses to ignoring bare nulls,
    a future missing face ships GREEN — the exact blind spot (i)(v) exist to kill.
    """
    synthetic = {
        "helpers.MappedBoth": {"python": "p", "ts": "t", "allowlist_reason": None},
        "helpers.TsGap": {"python": "only_py", "ts": None, "allowlist_reason": None},
        "helpers.PyGap": {"python": None, "ts": "onlyTs", "allowlist_reason": None},
        "helpers.Documented": {"python": "px", "ts": None, "allowlist_reason": "tracked follow-up"},
    }
    ts_gaps, py_gaps = undocumented_gaps(synthetic)
    assert ts_gaps == ["helpers.TsGap"], ts_gaps
    assert py_gaps == ["helpers.PyGap"], py_gaps


def test_ts_scanner_extracts_an_inline_export_pure() -> None:
    """The TS scanner MUST see inline exports, not just barrel re-exports.

    Pure in-test simulation — does not touch real source. If this regresses to
    barrel-only, an inline face like createSigningTransport becomes invisible and a future
    missing inline export ships GREEN.
    """
    synthetic = (
        "// a plain module, not a barrel\n"
        "import { foo } from './x.ts';\n"
        "export async function createSigningTransport<R>(signer: S): R {\n"
        "  return signer as R;\n"
        "}\n"
        "export const OFFER_SIGNATURE_ALGORITHM = 'EdDSA';\n"
        "export interface SigningTransportOptions {}\n"
    )
    found = scan_ts_module_text(synthetic)
    assert "createSigningTransport" in found, "inline `export function` not detected"
    assert "OFFER_SIGNATURE_ALGORITHM" in found, "inline `export const` not detected"
    assert "SigningTransportOptions" in found, "inline `export interface` not detected"


def test_ts_enumerator_finds_the_inline_signing_transport_face() -> None:
    """The LIVE TS surface must expose the inline createSigningTransport (guard-the-guard).

    createSigningTransport is `export function` inline in core/signing-transport.ts — the
    SigningTransport family whose past TS absence motivated this gate. If the enumerator
    cannot see it, the gate is blind exactly where it matters.
    """
    assert "createSigningTransport" in enumerate_ts()


def test_gate_bites_when_a_mapped_face_goes_missing() -> None:
    """Removing a mapped face from a language surface MUST turn the gate RED.

    This is the "would have caught TS shipping without CachedOfferKeyResolver /
    SigningTransport" proof: both are mapped, so dropping them from the TS surface must
    produce presence failures.
    """
    parity_map = load_map()
    py = enumerate_python()
    ts = enumerate_ts()

    # sanity: with the true surfaces there are no presence failures
    assert not presence_failures(parity_map["symbols"], py, ts)

    crippled_ts = ts - {"CachedOfferKeyResolver", "createSigningTransport"}
    failures = presence_failures(parity_map["symbols"], py, crippled_ts)
    assert any("CachedOfferKeyResolver" in f for f in failures), failures
    assert any("createSigningTransport" in f for f in failures), failures


def test_completeness_bites_on_an_unmapped_go_symbol() -> None:
    """A live Go public symbol absent from BOTH map halves MUST turn the gate RED."""
    parity_map = load_map()
    injected = {"helpers.FakeUnmappedSymbol": "FakeUnmappedSymbol"}
    failures = completeness_failures(injected, parity_map)
    assert any("FakeUnmappedSymbol" in f for f in failures), failures


def test_staleness_bites_on_a_map_entry_with_no_go_symbol() -> None:
    """A map entry naming a symbol Go no longer exports MUST turn the gate RED.

    Checked on BOTH halves: an exclusion is the half that outlived its symbol in
    practice, and a `symbols` entry would be just as invisible to the
    live-Go-first walk.
    """
    live = {"helpers.RealSymbol": "RealSymbol"}
    excluded_stale: ParityMap = {
        "symbols": {},
        "go_exclusions": {"helpers.RealSymbol": "reason", "connect.GoneOption": "reason"},
    }
    failures = staleness_failures(live, excluded_stale)
    assert any("connect.GoneOption" in f for f in failures), failures
    assert not any("RealSymbol" in f for f in failures), failures

    mapped_stale: ParityMap = {
        "symbols": {"helpers.GoneType": {"python": "gone", "ts": "gone", "allowlist_reason": None}},
        "go_exclusions": {},
    }
    assert any("helpers.GoneType" in f for f in staleness_failures(live, mapped_stale))


def test_reading_the_sync_facade_is_load_bearing_or_it_is_not() -> None:
    """Say which, out loud, instead of leaving a no-op looking like coverage.

    ``fora_sdk.sync`` deliberately mirrors the async names, so enumerating it adds nothing
    TODAY. That is the fact worth pinning: if a symbol ever exists only on the blocking
    face, this assertion fails and whoever added it learns the gate now covers them, rather
    than the enumeration silently doing nothing forever.
    """

    aggregated = set(fora_sdk.__all__) | set(resolvers.__all__) | set(client.__all__)
    sync_only = set(blocking.__all__) - aggregated
    assert not sync_only, (
        "the blocking facade now exports names the async face does not: "
        f"{sorted(sync_only)}. They are in the parity surface — give each one a "
        "symbol-map entry, and rewrite this test to say so."
    )


def test_the_sync_facade_exports_every_class_it_defines() -> None:
    """The other direction, which is where the hole was.

    ``enumerate_python`` builds the blocking face's contribution from ``__all__``, and the
    check above only ever subtracts FROM it. So a class defined in the module and left OUT
    of ``__all__`` is invisible to both: it does not reach the aggregated surface, and it
    cannot make the difference above non-empty. That is how the blocking CatalogClient
    shipped defined-but-unexported while its async twin was exported — no assertion in
    this file could have gone red.

    Compared as a SUBSET rather than an equality: ``ClientConfig`` is re-exported here for
    a caller's convenience and defined elsewhere, so requiring the two sets to match would
    fail on a name that is legitimately not this module's. Filtering on ``__module__`` is
    what keeps the check to the classes this file actually owns.
    """

    defined = {
        name
        for name, obj in vars(blocking).items()
        if inspect.isclass(obj) and obj.__module__ == blocking.__name__ and not name.startswith("_")
    }
    assert defined, "no public class found in fora_sdk.sync — this check would be vacuous"

    missing = defined - set(blocking.__all__)
    assert not missing, (
        f"the blocking facade defines {sorted(missing)} but does not export them. A public "
        "class absent from __all__ is unreachable through `from fora_sdk.sync import *` and "
        "invisible to the surface gate, which reads this module through __all__."
    )
