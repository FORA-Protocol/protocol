"""Carrying a baseline entry to the identity its finding has after its file moved.

A finding's identity names its file (format_model.Finding), so a finding whose code
moved to another file reads as a new finding, and its old entry as one that no
longer occurs. `carry` restates what a reference baseline allows in the
identities another state has now, by these rules, none of which lets the count of
findings grow. Git says where a file went (Changes, which the --base-ref commands
read). No rule carries an entry to another file because the finding reads the same
there: an identical finding in a file git does not report as a rename or a copy is
a new finding.

- An identity that occurs in both keeps the reference's allowance for it, as
  before: as many findings as both hold, each paired with the reference's sizes
  worst to worst.
- A move: a finding the reference does not hold at its identity takes the place
  of one the reference holds to spare (one that no longer occurs where it was)
  with the same move key, when git reports the finding's file as a rename of the
  spare one's file, or as a copy of it unless the format's Policy refuses copies.
  A format's Policy (POLICIES) names its key; the default key is the rule, the
  message and the text of the line, so the finding moved with its line; a finding
  with no line has no key. Under the jscpd policy every clone has a key, the hash
  of its fragment (clone_move_key), and names two files (clone_files): its entry
  moves when git reports a rename or a copy for each of the two that changed. The
  spare entries are paired with the findings that need one, worst size to worst
  size, so a moved finding may not be worse than the entry it takes.
- A finding with no key: its entry follows its file when git sees the file
  renamed, and a file git sees as a copy takes the entry of its source when the
  source no longer has that finding, unless the format's Policy refuses copies.
- A file renamed and rewritten until git no longer sees the rename keeps nothing,
  which is the safe direction.
- A tool change, which the --base-ref commands also report (Changes.tool_changed),
  only for a change that edits nothing but the gate's tool files and baselines,
  and of a file named in part nothing beyond the tool's part (ratchet.py,
  toolfiles.py): in each file, the findings the tool reports now take the entries
  of that file, whatever their rule, message or line, as long as the file has no
  more findings than before, and each at the size the tool now measures. No code
  changed, and nothing the code depends on, so what changed is how the tool reads
  it; a change that also edits code, or the code's dependencies beside a tool's
  part of a lockfile, re-keys nothing, so a change of tool cannot carry a finding
  that code brought, in the file it edits or in another.

The result is a State over the reference's entries as they read now; `exceeds`
and `record` (baseline.py) compare against it as against any baseline. Nothing
here runs a program or reads a file.
"""

from __future__ import annotations

import itertools
import math
from collections import defaultdict
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

from baseline import State, describe, partition
from scan_formats import CLONE

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Hashable, Mapping

    from format_model import Finding

    MoveKey = Callable[[Finding], Hashable | None]
    Files = Callable[[Finding], tuple[str, ...]]
    # (badness, finding) pairs: a size as State holds it, and the finding it is of.
    Held = list[tuple[float, Finding]]
    # The sizes of the findings of each identity that the other side does not match.
    Unmatched = dict[Finding, list[float]]


def default_move_key(f: Finding) -> tuple[str, str, str] | None:
    """Return what a finding keeps when its code moves to another file, or None.

    A finding that points at a line moves with that line's text, its rule and its
    message. A finding about a whole file has no line to move with, so it moves
    only with its file.
    """
    return (f.rule, f.message, f.source) if f.source else None


def own_file(f: Finding) -> tuple[str, ...]:
    """Return the files a finding names: its own."""
    return (f.path,)


@dataclass(frozen=True)
class Policy:
    """How the entries of one format's findings follow their code to another file.

    `move_key` names what a finding keeps when its line moves to another file;
    a finding it gives no key moves only with its file. `files` names the files a
    finding is in, each of which git has to report renamed or copied for the
    entry to move. `copies` says whether a file git sees as a copy takes its
    source's entry.
    """

    move_key: MoveKey = default_move_key
    files: Files = own_file
    copies: bool = True


def no_move_key(_: Finding) -> None:
    """Give no finding a move key: its entry moves only with its renamed file."""


def clone_move_key(f: Finding) -> tuple[str, str] | None:
    """Return the key a clone's entry moves by: its rule and the hash of its fragment.

    A clone names both its files, so moving a copy to another file changes the
    clone's path or its message, and its entry moves to the clone jscpd reports
    with the same hash. jscpd reports the same hash only while it gives the same
    fragment (scan_formats.parse_jscpd): a move that changes the order it reads the two
    files in, or the token after the copy, gives a new hash, and nothing carries
    the entry.
    """
    m = CLONE.search(f.message)
    return (f.rule, str(m["digest"])) if m else None


def clone_files(f: Finding) -> tuple[str, ...]:
    """Return the two files a clone names: its path, and the file its message names,
    which is its path again for a clone within one file."""
    m = CLONE.search(f.message)
    return (f.path, str(m["other"]) if m and m["other"] else f.path)


# The Policy of each format that does not carry by the default, by its --format name.
POLICIES: dict[str, Policy] = {
    # An inline suppression silences a tool over the code around it. Its entry
    # never moves to another file, by a move or a copy, where it would silence
    # code it was never written for; it follows its file when git sees the file
    # renamed.
    "suppressions": Policy(move_key=no_move_key, copies=False),
    # A clone's entry moves by the hash of its fragment, so across a rename or a copy
    # of either of its files it keeps its entry only if jscpd reports the same hash.
    "jscpd": Policy(move_key=clone_move_key, files=clone_files),
}


def policy_of(fmt: str) -> Policy:
    """Return how the entries of the format `fmt` are carried."""
    return POLICIES.get(fmt, Policy())


@dataclass(frozen=True)
class Carried:
    """One entry carried from the identity it had to the one its finding has now."""

    old: Finding
    new: Finding

    def __str__(self) -> str:
        if self.old.path != self.new.path:
            return f"{describe(self.new, 1)} (from {self.old.path})"
        return f"{describe(self.new, 1)} (was [{self.old.rule}] {self.old.message})"


@dataclass(frozen=True)
class Changes:
    """What git reports changed between the reference's commit and the tree now.

    `renames` maps each renamed path to its new one, `copies` lists each copy as
    (source, copy), and `changed` holds every path that was added, removed,
    modified, renamed or copied. `tool_changed` says that the gate's tool changed,
    in a change that edits nothing else (ratchet.py), and `at_base` lists the paths
    of the reference's commit, which only a tool change needs.
    """

    renames: Mapping[str, str] = field(default_factory=dict)
    copies: tuple[tuple[str, str], ...] = ()
    changed: frozenset[str] = frozenset()
    tool_changed: bool = False
    at_base: frozenset[str] = frozenset()

    def rekeys(self, path: str) -> bool:
        """Say whether a tool change re-keys the findings of `path`: it is unchanged."""
        return self.tool_changed and path in self.at_base and path not in self.changed

    def went(self, copies: bool) -> frozenset[tuple[str, str]]:
        """Return each rename, and if `copies` each copy, as (old path, new path)."""
        return frozenset(self.renames.items()) | frozenset(self.copies if copies else ())


def _worst_first(items: Held) -> Held:
    return sorted(items, key=lambda item: (-item[0], item[1]))


def _allow(state: State, f: Finding, sizes: list[float], lower: bool) -> None:
    """Add to `state` an allowance of `f` for len(`sizes`) findings at those sizes.

    `math.inf` is a finding that allows any size. An identity holds a size for
    each of its findings or for none, so once one of them allows any size, all do.
    """
    if not sizes:
        return
    known = state.sizes.get(f, [] if state.counts[f] == 0 else None)
    state.counts[f] += len(sizes)
    if lower:
        state.lower.add(f)
    if known is None or any(math.isinf(s) for s in sizes):
        state.sizes.pop(f, None)
    else:
        state.sizes[f] = sorted([*known, *sizes], reverse=True)


def _rekeyed(ref: State, now: State, allowed: State) -> list[Carried]:
    """Allow `now`'s findings of each file the entries `ref` held there, at their sizes now.

    Both hold only files a tool change re-keys. A file gets no more findings than
    `ref` held there. When it would, the findings `ref` held, and then those on a
    line `ref` had a finding on, are allowed first, so the one refused is the one
    the new tool found anew.
    """
    carried = []
    for path in sorted({f.path for f in now.counts}):
        before = sorted(f for f in ref.counts if f.path == path)
        room = sum(ref.counts[f] for f in before)
        lines = {f.source for f in before}
        here = sorted(
            (f for f in now.counts if f.path == path),
            key=lambda f: (f not in ref.counts, f.source not in lines, f),
        )
        gone = [f for f in before if f not in now.counts]
        for f in here:
            take = min(now.counts[f], room)
            room -= take
            _allow(allowed, f, now.sizes_of(f)[:take], f in now.lower)
            if take and gone and f not in ref.counts:
                was = next((g for g in gone if g.source == f.source), gone[0])
                gone.remove(was)
                carried.append(Carried(was, f))
    return carried


def _renamed(
    ref: State, renames: Mapping[str, str], move_key: MoveKey
) -> tuple[State, dict[Finding, Finding]]:
    """Return `ref` with each entry that has no move key at the new path of its file.

    Also return, for each identity a rename produced, the one it had.
    """
    out = State()
    origins: dict[Finding, Finding] = {}
    for f, n in ref.counts.items():
        g = f
        if move_key(f) is None and f.path in renames:
            g = replace(f, path=renames[f.path])
            origins[g] = f
        _allow(out, g, ref.sizes_of(f)[:n], f in ref.lower)
    return out, origins


def _match(ref: State, now: State, allowed: State) -> tuple[Unmatched, Unmatched]:
    """Allow each identity both hold as before; return what each side has left over.

    The reference's leftover entries are spare, and the findings now that it does
    not hold at their identity need one.
    """
    spare: Unmatched = {}
    need: Unmatched = {}
    for f, n in ref.counts.items():
        kept = min(n, now.counts.get(f, 0))
        sizes = ref.sizes_of(f)
        _allow(allowed, f, sizes[:kept], f in ref.lower)
        if n > kept:
            spare[f] = sizes[kept:]
    for f, n in now.counts.items():
        kept = min(n, ref.counts.get(f, 0))
        if n > kept:
            need[f] = now.sizes_of(f)[kept:]
    return spare, need


def _pair(offered: Held, wanted: Held, allowed: State, ref: State) -> list[Carried]:
    """Give each wanted finding an offered entry, worst size to worst size."""
    carried = []
    for (_, f), (size, origin) in zip(_worst_first(wanted), _worst_first(offered), strict=False):
        _allow(allowed, f, [size], origin in ref.lower)
        carried.append(Carried(origin, f))
    return carried


def _use(pool: Unmatched, f: Finding, n: int) -> None:
    """Remove from `pool` the `n` worst sizes of `f`, which a pairing took."""
    rest = pool[f][n:]
    if rest:
        pool[f] = rest
    else:
        del pool[f]


def _copied(
    spare: Unmatched,
    need: Unmatched,
    allowed: State,
    ref: State,
    changes: Changes,
    move_key: MoveKey,
) -> list[Carried]:
    """Give a copy's whole-file finding the entry its source no longer uses."""
    carried: list[Carried] = []
    for source, copy in changes.copies:
        for f in [f for f in spare if f.path == source and move_key(f) is None]:
            g = replace(f, path=copy)
            if g in need:
                done = _pair([(s, f) for s in spare[f]], [(s, g) for s in need[g]], allowed, ref)
                _use(spare, f, len(done))
                _use(need, g, len(done))
                carried += done
    return carried


def _followed(
    old: tuple[str, ...], new: tuple[str, ...], went: Collection[tuple[str, str]]
) -> bool:
    """Say whether each file of `old` is a file of `new`, or `went` there, one to one."""
    return any(
        all(a == b or (a, b) in went for a, b in zip(old, order, strict=True))
        for order in itertools.permutations(new)
    )


def _moved(
    spare: Unmatched, need: Unmatched, allowed: State, ref: State, policy: Policy, changes: Changes
) -> list[Carried]:
    """Give each finding that needs an entry a spare one with the same move key, whose
    files git reports renamed or copied to the finding's, worst size to worst size."""
    went = changes.went(policy.copies)
    offered: dict[Hashable, Held] = defaultdict(list)
    for f, sizes in spare.items():
        if (key := policy.move_key(f)) is not None:
            offered[key] += [(s, f) for s in sizes]
    carried: list[Carried] = []
    for _, f in _worst_first([(s, f) for f, sizes in need.items() for s in sizes]):
        # A finding with no key finds no entry here: no entry is offered under None.
        entries = offered.get(policy.move_key(f), [])
        files = policy.files(f)
        took = next(
            (e for e in _worst_first(entries) if _followed(policy.files(e[1]), files, went)), None
        )
        if took is not None:
            entries.remove(took)
            _allow(allowed, f, [took[0]], took[1] in ref.lower)
            carried.append(Carried(took[1], f))
    return carried


def carry(ref: State, now: State, policy: Policy, changes: Changes) -> tuple[State, list[Carried]]:
    """Return what `ref` allows, restated in `now`'s identities, and the entries carried.

    `policy` is how the format's entries move, and `changes` what git reports since
    `ref`'s commit: the renames and the copies, and a tool change's re-keying.
    """
    move_key = policy.move_key
    allowed = State(lower=set(ref.lower))
    rekeyed_ref, ref = partition(ref, lambda f: changes.rekeys(f.path))
    rekeyed_now, now = partition(now, lambda f: changes.rekeys(f.path))
    carried = _rekeyed(rekeyed_ref, rekeyed_now, allowed)
    ref, origins = _renamed(ref, changes.renames, move_key)
    spare, need = _match(ref, now, allowed)
    carried += [Carried(origins[f], f) for f in sorted(origins) if f in now.counts]
    if policy.copies:
        carried += _copied(spare, need, allowed, ref, changes, move_key)
    carried += _moved(spare, need, allowed, ref, policy, changes)
    for f, sizes in spare.items():
        if move_key(f) is None:
            # A whole-file entry that went nowhere stays where it was, allowing what it did.
            _allow(allowed, f, sizes, f in ref.lower)
    return allowed, carried
