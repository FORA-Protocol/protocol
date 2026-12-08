"""The static bound on the work of evaluating a registration schema.

Split from :mod:`fora_sdk.regschema`: a walk that counts the evaluations a schema may cost,
so a small schema cannot hide an unbounded one.
"""

from __future__ import annotations

from typing import Any

from fora_sdk._regschema_vocab import (
    _NON_SCHEMA_KEYWORDS,
    _REFERENCE_KEYWORDS,
    _SCHEMA_MAP_KEYWORDS,
    MAX_REGISTRATION_SCHEMA_EVALUATIONS,
    MAX_REGISTRATION_SCHEMA_REF_HOPS,
    SchemaVerdict,
)

# --- work bound -----------------------------------------------------------------

# Keywords holding a LIST of subschemas, each of which may be evaluated against the
# same instance. They are what makes cost multiply along a reference chain.
_BRANCH_KEYWORDS = frozenset({"anyOf", "oneOf", "allOf", "prefixItems"})


# Keywords holding exactly one subschema.
_SINGLE_SUBSCHEMA_KEYWORDS = frozenset(
    {
        "not",
        "if",
        "then",
        "else",
        "items",
        "contains",
        "propertyNames",
        "additionalProperties",
        "unevaluatedProperties",
        "unevaluatedItems",
        "contentSchema",
    }
)


# Saturation point. Counting stops here rather than continuing to a number that
# carries no information past the cap.
_COST_CEILING = MAX_REGISTRATION_SCHEMA_EVALUATIONS + 1


def _subschemas(key: str, value: Any) -> list[Any]:
    """The subschemas a keyword's value holds: each member of a branch list or a name map,
    or the value itself when it is not the shape the keyword takes, which is the
    compiler's to reject."""
    if key in _BRANCH_KEYWORDS:
        return list(value) if isinstance(value, list) else [value]
    if key in _SINGLE_SUBSCHEMA_KEYWORDS:
        return [value]
    if key in _SCHEMA_MAP_KEYWORDS:
        return [value[name] for name in sorted(value)] if isinstance(value, dict) else [value]
    return []


class _CostWalker:
    """Counts the worst-case number of subschema evaluations, and — because counting
    means following every reference to its target — also decides whether a reference
    cycle is present and whether a same-document reference resolves at all."""

    def __init__(self, root: Any) -> None:
        self.root = root
        self.anchors: dict[str, Any] = {}
        _collect_anchors(root, self.anchors)
        self.memo: dict[str, int] = {}
        # The longest chain of further $ref hops starting at each counted location,
        # written at exactly the moment ``memo`` is — the two are always written
        # together, so a value read out of ``below`` is as final as the cost beside it.
        # It is a property of the LOCATION rather than of the walk that reached it,
        # which is what makes the chain count independent of the order a document
        # happens to list its references in.
        self.below: dict[str, int] = {}
        # The longest hop count at which each pending reference has been reached, so the
        # iterative driver resumes its walk at the depth of the longest route it knows.
        # This feeds the GUARD, not the bound: the bound is stated over ``below``, which
        # is exact whatever depth a resumed walk starts from, so the only thing a
        # shorter route here costs is a later refusal. Longest, because a guard that
        # stops early should use the route that reaches the limit first.
        self.hops: dict[str, int] = {}
        self.on_stack: set[str] = set()
        self.verdict: SchemaVerdict = "accepted"

    def fail(self, verdict: SchemaVerdict) -> int:
        if self.verdict == "accepted":
            self.verdict = verdict
        return _COST_CEILING

    def cost(self, node: Any, missing: set[str] | None = None, hops: int = 0) -> tuple[int, int]:
        """The worst-case evaluations ``node`` can require against one instance, and the
        longest chain of ``$ref`` hops starting anywhere inside it.

        A boolean schema is one evaluation; an object schema is itself plus everything
        it can delegate to. The second number rides along because the reference bound is
        over the longest PATH, so something has to compute it, and this walk already
        follows every reference to its target — counting the two together is what keeps
        them consistent.

        ``$defs`` and ``definitions`` are deliberately NOT counted — they are
        reachable only through a reference, and counting them here as well would
        charge a shared definition once per declaration plus once per use.
        """
        if self.verdict != "accepted":
            return _COST_CEILING, 0
        if not isinstance(node, dict):
            return 1, 0
        if missing is None:
            missing = set()
        total = 1
        below = 0
        for key in sorted(node):
            if key in _NON_SCHEMA_KEYWORDS or key in ("$defs", "definitions"):
                continue
            cost, sub_below = self._keyword_cost(key, node[key], missing, hops)
            total, below = _add_cost(total, cost), max(below, sub_below)
            if total >= _COST_CEILING:
                return _COST_CEILING, below
        return total, below

    def _keyword_cost(self, key: str, value: Any, missing: set[str], hops: int) -> tuple[int, int]:
        """What one keyword of a schema adds: its cost, and the longest reference chain
        below it. A keyword that holds no subschema and no reference adds nothing."""
        if key in _REFERENCE_KEYWORDS:
            if not isinstance(value, str):
                return 0, 0
            cost, ref_below = self._ref_contribution(value, missing, hops + 1)
            # The reference is itself a hop, so the chain through it is one
            # longer than whatever chain remains below its target.
            return cost, 1 + ref_below
        total = 0
        below = 0
        for sub in _subschemas(key, value):
            cost, sub_below = self.cost(sub, missing, hops)
            total, below = _add_cost(total, cost), max(below, sub_below)
        return total, below

    def root_cost(self) -> int:
        """The whole document's cost, driving any reference the root walk defers.

        The structural walk records a reference it has not yet counted rather than
        recursing into it, so the entry point has to keep running it until nothing is
        outstanding — the same loop ``ref_cost`` runs, one level up.
        """
        while True:
            missing: set[str] = set()
            total, _ = self.cost(self.root, missing, 0)
            if self.verdict != "accepted":
                return _COST_CEILING
            if not missing:
                return total
            for dep in sorted(missing):
                self.ref_cost(dep)
                if self.verdict != "accepted":
                    return _COST_CEILING

    def _ref_contribution(self, ref: str, missing: set[str], hops: int) -> tuple[int, int]:
        """What a reference adds to the enclosing schema's cost, and how long a chain
        runs below its target, if those are already known. A target not yet counted is
        recorded as a dependency and contributes nothing for now; the driver in
        ``ref_cost`` counts it and re-runs this walk, and by then both are memoised.

        ``hops`` is the number of references already followed to reach this one. It is
        tracked explicitly rather than read off ``len(self.on_stack)``, which is a search
        FRONTIER in this port rather than a path: a schema whose references branch puts
        siblings on that set, so its size is not the chain length. The bound is a number
        in the contract, so all three SDKs have to compute the same quantity by
        construction and not by coincidence.

        The chain through this reference is ``hops + below``: what it took to arrive,
        plus what remains beneath the target. Both halves are needed. A count that
        watches only the first half measures the walk instead of the document — it
        passes a chain split into short segments that are each entered from the root,
        and it answers the same graph differently depending on the order that document
        happens to list its references in.
        """
        if ref in self.memo:
            # ONE check, here at the reference site. This port defers a target it has
            # not counted, so by the pass on which a site's contribution is final the
            # target is always memoised — which makes this the single place every
            # reference is measured, exactly as the recursive ports measure it at their
            # single site. Stating the condition a second time where a target is counted
            # would state it twice, and a condition stated twice is a condition neither
            # statement is responsible for.
            if hops + self.below[ref] > MAX_REGISTRATION_SCHEMA_REF_HOPS:
                return self.fail("ref_chain_too_long"), self.below[ref]
            return self.memo[ref], self.below[ref]
        if ref in self.on_stack:
            return self.fail("ref_cycle"), 0
        # After the cycle check, so a chain that closes on itself still reports the more
        # specific diagnosis. A guard rather than the bound: it keeps a chain as long as
        # the size cap admits from being followed to its end before anything refuses it.
        if hops > MAX_REGISTRATION_SCHEMA_REF_HOPS:
            return self.fail("ref_chain_too_long"), 0
        missing.add(ref)
        self.hops[ref] = max(self.hops.get(ref, hops), hops)
        return 0, 0

    def ref_cost(self, ref: str) -> int:
        """Count a reference's target once and remember it.

        The walk over the reference GRAPH is iterative, with an explicit stack, while
        the walk over a single schema's structure stays recursive. That split is the
        point: structural depth is already bounded at
        MAX_REGISTRATION_SCHEMA_DEPTH by the lexical scan that runs before this, but the
        length of a ``$ref`` chain is bounded only by the document's size — and a flat
        chain of definitions is three containers deep, so the depth cap never sees it. A
        recursive walk therefore ran out of interpreter stack on a document well under
        the size cap and raised out of a face documented as never raising, where the
        other two SDKs answered.

        A location already being counted is a cycle: its cost is not finite, and it is
        what made this port abort rather than answer.
        """
        if ref in self.memo:
            return self.memo[ref]
        stack: list[str] = [ref]
        self.on_stack.add(ref)
        while stack:
            cur = stack[-1]
            target, ok = self.resolve(cur)
            if not ok:
                return self.fail("uncompilable")
            missing: set[str] = set()
            total, below = self.cost(target, missing, self.hops.get(cur, 0))
            if self.verdict != "accepted":
                return _COST_CEILING
            if missing:
                # Count the dependencies first, then re-run this node's walk with them
                # memoised. Each node is walked at most once more than it has batches
                # of new dependencies, so a flat chain costs one extra pass per link.
                for dep in sorted(missing):
                    if dep in self.on_stack:
                        return self.fail("ref_cycle")
                    stack.append(dep)
                    self.on_stack.add(dep)
                continue
            # Written together, so a `below` read anywhere is as final as the cost
            # beside it. A walk cut short by the cost ceiling records a partial `below`,
            # which cannot produce a wrong accept: a saturated cost is
            # MAX_REGISTRATION_SCHEMA_EVALUATIONS + 1 and refuses the document as too
            # complex whatever its chain length.
            self.memo[cur] = total
            self.below[cur] = below
            self.on_stack.discard(cur)
            stack.pop()
        return self.memo[ref]

    def resolve(self, ref: str) -> tuple[Any, bool]:
        """Follow a same-document reference. The scan has already refused anything not
        beginning with "#", so only three forms reach here: the whole document, an RFC
        6901 pointer into it, and a ``$anchor`` name."""
        frag = ref.removeprefix("#")
        if not frag:
            return self.root, True
        if not frag.startswith("/"):
            if frag in self.anchors:
                return self.anchors[frag], True
            return None, False
        node = self.root
        for raw_token in frag[1:].split("/"):
            found, node = _member(node, raw_token.replace("~1", "/").replace("~0", "~"))
            if not found:
                return None, False
        return node, True


def _member(node: Any, token: str) -> tuple[bool, Any]:
    """Step one RFC 6901 token into ``node``: whether it names a member, and the member."""
    if isinstance(node, dict) and token in node:
        return True, node[token]
    if isinstance(node, list) and token.isdigit() and int(token) < len(node):
        return True, node[int(token)]
    return False, None


def _add_cost(a: int, b: int) -> int:
    if a >= _COST_CEILING or b >= _COST_CEILING or a + b >= _COST_CEILING:
        return _COST_CEILING
    return a + b


def _collect_anchors(node: Any, out: dict[str, Any]) -> None:
    """Index every ``$anchor`` so a "#name" reference resolves without a second walk
    per reference."""
    if isinstance(node, dict):
        anchor = node.get("$anchor")
        if isinstance(anchor, str) and anchor not in out:
            out[anchor] = node
        for key in sorted(node):
            _collect_anchors(node[key], out)
    elif isinstance(node, list):
        for item in node:
            _collect_anchors(item, out)


def _check_evaluation_cost(doc: Any) -> SchemaVerdict:
    """Bound how much work validating a payload can cost. The size and depth caps
    bound the DOCUMENT and say nothing about this."""
    walker = _CostWalker(doc)
    cost = walker.root_cost()
    if walker.verdict != "accepted":
        return walker.verdict
    if cost > MAX_REGISTRATION_SCHEMA_EVALUATIONS:
        return "too_complex"
    return "accepted"
