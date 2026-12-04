"""Reads the three SDK surfaces and checks them against ``sdk/parity/symbol-map.json``.

The Go surface is read with ``go doc``, the Python surface from the live modules and the
TypeScript surface by scanning the modules ``sdk/ts/package.json`` exports. The API-surface
parity tests call these; the checks are pure, so a test can also hand them a surface it
broke on purpose.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from typing import TYPE_CHECKING, Any

import fora_sdk
from fora_sdk import client, music, resolvers, testing
from fora_sdk import sync as blocking
from harness.corpus import REPO_ROOT, SYMBOL_MAP, TS_PACKAGE, TS_SDK, load_json

if TYPE_CHECKING:
    from types import ModuleType

# JSON shapes read out of symbol-map.json.
ParityMap = dict[str, Any]


Entry = dict[str, Any]


_GO_PACKAGES = (
    "helpers",
    "resolvers",
    "core",
    "connect",
    "connectserver",
    "profiles/music",
    "helperstest",
)


# RATCHET — this baseline may only ever DECREASE. Each allowlisted symbol is a
# deliberate, DOCUMENTED cross-language divergence, in one of two flavors:
#   * FULL divergence (python AND ts BOTH null) — backed by a DECISION bullet in
#     docs/sdk-parity-matrix.md reached via decision_anchor (the three connectserver
#     handler bindings).
#   * PARTIAL gap (one language present, the other genuinely absent) — backed by an
#     inline allowlist_reason naming the one-sided divergence. The 14 partial gaps are
#     all language-idiom folds, most absorbed from the old BASELINE_PY_ONLY_GAP ratchet —
#     Go NewX constructor funcs that fold into Python class constructors (among them
#     the four client factories, connect.NewAdminClient included), and Go/TS options
#     types that fold into Python constructor kwargs. Each carries
#     a per-entry reason; none is a symbol Python is missing. (The two former
#     ErrUnknownKey partial gaps are RESOLVED: TS now exports the UnknownKey error
#     class, completing the resolver error taxonomy in all three languages.)
# A change that RAISES this number adds a new divergence and MUST be reviewed as such:
# bumping the constant is the whole tell. Never raise it to make a red gate green — map
# the symbol (fill the name) or record the divergence. The one sanctioned growth is a NEW
# Go symbol of an ALREADY-RECORDED divergence class, arriving with that class's reason or
# DECISION anchor: 14 -> 16 admitted the catalog client's Go factory (the same ctor-fold
# every other NewX carries) and the Catalog handler binding (a third symbol under the
# existing "full Connect handler binding" decision). A bare null, or a reason written to
# make the gate pass, is never that. Moved 6 -> 16 ONLY by
# documenting the ten previously-OPAQUE Python-null gaps (BASELINE_PY_ONLY_GAP 19 -> 0
# in the same change — 19 undocumented divergences became 10 documented ones and 9
# exported Python symbols; that trade is the one sanctioned growth shape — every entry
# must arrive with its reason, never bare), then shrunk 16 -> 14 by resolving the two
# ErrUnknownKey gaps, then grew 14 -> 16 under the sanctioned shape above, then 16 -> 17
# under it again: the registration-requirements reader's Go factory folds into the Python
# class constructor exactly as every other NewX does, and its reason is that same
# recorded one. One entry, one already-recorded class, and the bump is the review tell.
#
# Then 17 -> 16, a RESOLUTION rather than a fold: resolvers.NewWBADirectoryFetcher now
# maps to Python's create_wba_offer_directory_fetch. Its allowlist reason had claimed the
# face folded into "the Python WBAKeyResolver's injected directory-fetch seam (constructor
# default)", and that was false in three ways at once — WBAKeyResolver takes no fetch
# argument, the seam described belongs to CachedOfferKeyResolver on a different resolution
# path, and that one has no default at all. The gate could not catch it, because it checks
# the mapping and never the prose. Shipping the factory makes the entry a real 1:1 mapping
# and the ratchet tightens with it.
#
# Then 16 -> 17 under the sanctioned shape again: connect.NewAdminClient, the operator
# client's Go factory, folds into the Python AdminClient class constructor exactly as
# every other NewX does, and carries that same recorded reason. One entry, one
# already-recorded class.
#
# Then 17 -> 29, a NEW decision class: the holder-bound JWT delegation profile ships with
# one verifier, in Go (helpers.VerifyDelegation and its eleven input, result, error and
# profile-constant symbols), which the Exchange imports. The TypeScript and Python ports
# are deferred: the Exchange does not need them, and no public issue tracks them. All
# twelve entries carry the "delegation verifier" decision_anchor, so the gap is a DECISION
# bullet in the matrix, never a silent null. The failure-token constants sit in
# go_exclusions like the PoP tokens. Shrinks back by twelve when the two ports land.
BASELINE_ALLOWLIST = 29


# HARD ZERO (was a shrink-only ratchet at 19) — undocumented TS-present / Python-null
# gaps. The PRESENCE check skips nulls, so absent this ceiling a NEW Python-null gap
# would ship GREEN — the exact blind spot this gate closes, in the Python direction.
# The original 19 were resolved to zero: 9 became exported Python symbols (the
# Verifier/Result/Mode/VerifiedOffer/RejectedOffer family, the two *_SIGNATURE_ALGORITHM
# constants, content_digest, and the RejectReason Literal), and 10 genuine language-idiom
# folds (Go NewX -> Python class ctor; Go/TS options types -> Python ctor kwargs) moved
# under BASELINE_ALLOWLIST with per-entry reasons. Both directions now sit at hard zero:
# every new gap must be RESOLVED (fill the python name) or DOCUMENTED (allowlist_reason),
# never left bare. Do not raise this from 0.
BASELINE_PY_ONLY_GAP = 0


# --------------------------------------------------------------------------- #
# Surface enumerators
# --------------------------------------------------------------------------- #
def go_available() -> bool:
    return shutil.which("go") is not None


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


#: The public Python modules the surface gate reads, in one place. Both
#: ``enumerate_python`` and the rationale-truth guard below resolve names through this
#: list; keeping two copies is how they came to disagree, with ``fora_sdk.sync`` present
#: in one and absent from the other.
def public_modules() -> list[ModuleType]:

    return [fora_sdk, resolvers, client, blocking, music, testing]


def enumerate_python() -> set[str]:
    """The public Python surface: the aggregator plus each IO package's own ``__all__``.

    The aggregator flattens the faces a caller reaches for by name, but not every constant
    the client tier owns — bounds and timeouts belong beside the client that applies them
    rather than in a namespace of ninety names. Reading each package's ``__all__`` is what
    keeps those in scope, the same way ``resolvers`` was brought in when it landed.

    ``fora_sdk.sync`` is read for the same reason: it is a public face a caller imports by
    name, so a symbol existing only there would be invisible to this gate. Today it adds
    nothing — the blocking Client and BrokerClient carry the same names as their async
    twins, which the aggregator already exports — and reading it anyway is what keeps that
    true, because the alternative is discovering a sync-only export the day it ships. The
    test below pins the fact rather than the effect.
    """
    return {name for mod in public_modules() for name in mod.__all__}


_TS_INLINE_RE = re.compile(
    r"^export\s+(?:async\s+)?(?:function|const|class|interface|type|enum)\s+"
    r"([A-Za-z_$][\w$]*)"
)


_TS_REEXPORT_OPEN_RE = re.compile(r"export\s+(?:type\s+)?\{")


_TS_REEXPORT_NAME_RE = re.compile(r"^([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?$")


def scan_ts_module_text(text: str) -> set[str]:
    """Extract the public names a TS module exports.

    Handles BOTH inline ``export function/const/class/interface/type/enum <name>`` AND
    ``export { A, type B, C as D } from "..."`` re-export blocks. A barrel-only scan
    would miss every inline face (e.g. ``createSigningTransport``) — precisely the symbols
    this gate is built to protect.
    """
    names: set[str] = set()
    for line in text.splitlines():
        m = _TS_INLINE_RE.match(line.strip())
        if m:
            names.add(m.group(1))
    idx = 0
    while True:
        m = _TS_REEXPORT_OPEN_RE.search(text, idx)
        if not m:
            break
        close = text.find("}", m.end())
        if close == -1:
            break
        block = text[m.end() : close]
        for raw in block.split(","):
            part = re.sub(r"^type\s+", "", raw.strip())
            if not part:
                continue
            nm = _TS_REEXPORT_NAME_RE.match(part)
            if nm:
                names.add(nm.group(2) or nm.group(1))
        idx = close + 1
    return names


def enumerate_ts() -> set[str]:
    """The public TS surface: every symbol exported by a module in package.json exports."""
    pkg = load_json(TS_PACKAGE)
    names: set[str] = set()
    for rel in pkg["exports"].values():
        module = TS_SDK / rel.lstrip("./")
        names |= scan_ts_module_text(module.read_text(encoding="utf-8"))
    return names


# --------------------------------------------------------------------------- #
# Pure check helpers (shared by the live gate and its guard-the-guard meta-tests)
# --------------------------------------------------------------------------- #
def load_map() -> ParityMap:
    loaded: ParityMap = load_json(SYMBOL_MAP)
    return loaded


def presence_failures(
    symbols: dict[str, Entry], py_surface: set[str], ts_surface: set[str]
) -> list[str]:
    """Every non-null mapped python/ts name must be present in its live surface."""
    failures: list[str] = []
    for key, entry in symbols.items():
        if entry.get("allowlist_reason"):
            continue  # documented divergence — presence deliberately not asserted
        py = entry.get("python")
        ts = entry.get("ts")
        if py is not None and py not in py_surface:
            failures.append(f"{key}: mapped Python name {py!r} absent from fora_sdk surface")
        if ts is not None and ts not in ts_surface:
            failures.append(f"{key}: mapped TS name {ts!r} absent from package.json exports")
    return failures


def undocumented_gaps(symbols: dict[str, Entry]) -> tuple[list[str], list[str]]:
    """Split the asymmetric-null entries that carry NO allowlist_reason.

    A symbol present in one language but ``null`` in the other is a GAP. The PRESENCE
    check only asserts NON-null names, so a bare null is invisible to it — an
    undocumented claim that "this language legitimately lacks the face" that nobody
    verified. This is the exact hole the gate exists to kill.

    Returns ``(ts_gaps, py_gaps)`` where ts_gaps are python-present / ts-null and py_gaps
    are ts-present / python-null. Allowlisted entries (documented divergences) are
    excluded from both.
    """
    ts_gaps: list[str] = []
    py_gaps: list[str] = []
    for key, entry in symbols.items():
        if entry.get("allowlist_reason"):
            continue
        py = entry.get("python")
        ts = entry.get("ts")
        if py is not None and ts is None:
            ts_gaps.append(key)
        elif ts is not None and py is None:
            py_gaps.append(key)
    return ts_gaps, py_gaps


def completeness_failures(go_symbols: dict[str, str], parity_map: ParityMap) -> list[str]:
    """Every live Go public symbol must be a map key or an explicit exclusion."""
    mapped = set(parity_map["symbols"])
    excluded = set(parity_map["go_exclusions"])
    accounted = mapped | excluded
    return [
        f"{key} ({name}): live Go public symbol is neither in symbol-map.json 'symbols' "
        f"nor 'go_exclusions' — an unmapped Go symbol is invisible to the gate"
        for key, name in sorted(go_symbols.items())
        if key not in accounted
    ]


def staleness_failures(go_symbols: dict[str, str], parity_map: ParityMap) -> list[str]:
    """Every map key must still name a live Go public symbol.

    The mirror of completeness_failures. That walk starts from the live Go
    surface, so it can only see a symbol that was ADDED without a map entry; an
    entry left behind when its symbol was REMOVED is invisible to it, and stays
    in the published matrix indefinitely claiming a surface that no longer
    exists. Both directions are needed to keep the map an accurate description
    of the oracle.

    The live enumeration covers exactly _GO_PACKAGES, so a key naming any other
    package reads as stale — correctly: the gate claims authority over those
    packages and nothing else.
    """
    accounted = set(parity_map["symbols"]) | set(parity_map["go_exclusions"])
    return [
        f"{key}: mapped in symbol-map.json but no longer exported by Go — a removed "
        f"symbol left in the map keeps appearing in the generated parity matrix"
        for key in sorted(accounted - set(go_symbols))
    ]
