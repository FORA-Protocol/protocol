// The evaluation-cost bound of a registration schema (see regschema.ts).

import { isRecord } from "./loose-object.ts";
import {
	maxRegistrationSchemaEvaluations,
	maxRegistrationSchemaRefHops,
	type SchemaVerdict,
} from "./regschema-limits.ts";
import { nonSchemaKeywords, referenceKeywords, schemaMapKeywords, sortedKeys } from "./regschema-scan.ts";

// Keywords holding a LIST of subschemas, each of which may be evaluated against the
// same instance. They are what makes cost multiply along a reference chain.
const branchKeywords = new Set(["anyOf", "oneOf", "allOf", "prefixItems"]);

// Keywords holding exactly one subschema.
const singleSubschemaKeywords = new Set([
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
]);

// Saturation point: past the cap the exact value carries no information.
const costCeiling = maxRegistrationSchemaEvaluations + 1;

function addCost(a: number, b: number): number {
	if (a >= costCeiling || b >= costCeiling || a + b >= costCeiling) return costCeiling;
	return a + b;
}

/** Index every `$anchor` so a "#name" reference resolves without a second walk. */
function collectAnchors(node: unknown, out: Map<string, unknown>): void {
	if (Array.isArray(node)) {
		for (const item of node) collectAnchors(item, out);
		return;
	}
	if (!isRecord(node)) return;
	const anchor = node.$anchor;
	if (typeof anchor === "string" && !out.has(anchor)) out.set(anchor, node);
	for (const key of sortedKeys(node)) collectAnchors(node[key], out);
}

/**
 * Counts the worst-case number of subschema evaluations, and — because counting means
 * following every reference to its target — also decides whether a reference cycle is
 * present and whether a same-document reference resolves at all.
 */
/**
 * What a resolved reference location is worth, remembered once.
 *
 * Both fields are properties of the LOCATION rather than of the walk that reached it.
 * That is what makes them safe to memoise, and it is what the chain bound needs: cost is
 * the same by whichever route a target is reached, and chain length is not, so a memo
 * holding cost alone answers a later, longer route with a number that says nothing about
 * how much chain remains beneath it.
 */
interface RefFacts {
	/** Worst-case subschema evaluations at the target. */
	readonly cost: number;
	/** Longest chain of further $ref hops starting at the target. */
	readonly below: number;
}

/** One step of an RFC 6901 pointer: the child `token` names in `node`, or undefined when it names none. */
function pointerStep(node: unknown, token: string): { node: unknown } | undefined {
	if (isRecord(node)) return token in node ? { node: node[token] } : undefined;
	if (Array.isArray(node)) {
		return /^[0-9]+$/.test(token) && Number(token) < node.length ? { node: node[Number(token)] } : undefined;
	}
	return undefined;
}

/** The subschemas a keyword delegates to at the same reference depth. */
function subschemasOf(key: string, value: unknown): unknown[] {
	if (branchKeywords.has(key)) return Array.isArray(value) ? value : [value];
	if (singleSubschemaKeywords.has(key)) return [value];
	if (schemaMapKeywords.has(key)) return isRecord(value) ? sortedKeys(value).map((name) => value[name]) : [value];
	return [];
}

class CostWalker {
	readonly #root: unknown;
	readonly #anchors = new Map<string, unknown>();
	readonly #memo = new Map<string, RefFacts>();
	readonly #onStack = new Set<string>();
	verdict: SchemaVerdict = "accepted";

	constructor(root: unknown) {
		this.#root = root;
		collectAnchors(root, this.#anchors);
	}

	fail(v: SchemaVerdict): number {
		if (this.verdict === "accepted") this.verdict = v;
		return costCeiling;
	}

	/**
	 * The worst-case evaluations `node` can require against one instance, and the longest
	 * chain of `$ref` hops starting anywhere inside it.
	 *
	 * A boolean schema is one evaluation; an object schema is itself plus everything it
	 * can delegate to. The second number rides along because the reference bound is over
	 * the longest PATH, so something has to compute it, and this walk already follows
	 * every reference to its target — counting the two together is what keeps them
	 * consistent.
	 *
	 * `$defs` and `definitions` are deliberately NOT counted — they are reachable only
	 * through a reference, and counting them here as well would charge a shared
	 * definition once per declaration plus once per use.
	 */
	cost(node: unknown, hops: number): RefFacts {
		if (this.verdict !== "accepted") return { cost: costCeiling, below: 0 };
		if (!isRecord(node)) return { cost: 1, below: 0 };
		let total = 1;
		let below = 0;
		for (const key of sortedKeys(node)) {
			for (const r of this.#keywordFacts(key, node[key], hops)) {
				total = addCost(total, r.cost);
				below = Math.max(below, r.below);
			}
			if (total >= costCeiling) return { cost: costCeiling, below };
		}
		return { cost: total, below };
	}

	/** What one keyword of a schema contributes: the facts of each subschema it delegates to, and for a
	 * reference the facts of its target, one hop further. A keyword that holds data contributes none. */
	#keywordFacts(key: string, value: unknown, hops: number): RefFacts[] {
		if (nonSchemaKeywords.has(key) || key === "$defs" || key === "definitions") return [];
		if ((referenceKeywords as readonly string[]).includes(key)) {
			if (typeof value !== "string") return [];
			const r = this.refCost(value, hops + 1);
			// The reference is itself a hop, so the chain through it is one longer
			// than whatever chain remains below its target.
			return [{ cost: r.cost, below: 1 + r.below }];
		}
		return subschemasOf(key, value).map((child) => this.cost(child, hops));
	}

	/**
	 * Count a reference's target once and remember it, and enforce the chain bound at
	 * this reference. A location already being counted is a cycle: its cost is not
	 * finite, and it is what makes this port abort rather than answer.
	 *
	 * The chain through this reference is `hops + below`: what it took to arrive, plus
	 * what remains beneath the target. Both halves are needed. A count that watches only
	 * the first half measures the walk instead of the document — it passes a chain split
	 * into short segments that are each entered from the root, and it answers the same
	 * graph differently depending on the order that document happens to list its
	 * references in.
	 */
	refCost(ref: string, hops: number): RefFacts {
		const { facts, judge } = this.#refFacts(ref, hops);
		if (!judge) return facts;
		// ONE check, at the reference site, so it is applied identically whether the
		// target was just walked or was already known. Splitting it — once where a target
		// is counted and again where the memo answers — states the same condition twice,
		// and a condition stated twice is a condition neither statement is responsible
		// for.
		if (hops + facts.below > maxRegistrationSchemaRefHops) {
			return { cost: this.fail("ref_chain_too_long"), below: facts.below };
		}
		return facts;
	}

	/**
	 * A reference target's facts, from the memo when the target has been counted before
	 * and by walking it otherwise.
	 *
	 * `judge` is false when the walk has already reached a verdict of its own — a cycle,
	 * an unresolvable reference, a chain past the recursion guard — and the caller should
	 * propagate that rather than measure a chain that no longer means anything.
	 */
	#refFacts(ref: string, hops: number): { facts: RefFacts; judge: boolean } {
		const memo = this.#memo.get(ref);
		if (memo !== undefined) return { facts: memo, judge: true };
		if (this.#onStack.has(ref)) {
			return { facts: { cost: this.fail("ref_cycle"), below: 0 }, judge: false };
		}
		// After the cycle check, so a chain that closes on itself still reports the more
		// specific diagnosis. `hops` is tracked explicitly rather than read off the size
		// of #onStack: the two agree here, where the walk recurses and the set mirrors the
		// path, and they do NOT agree in a port whose walk is iterative and whose
		// equivalent set is a search frontier. The bound is a number in the contract, so
		// the three SDKs compute the same quantity by construction, not by coincidence.
		//
		// This is NOT the bound — the bound is the hops+below check above, which is
		// exact. It is a recursion guard: cost and refCost call each other, so without it
		// a chain as long as the size cap admits would be walked as deep as it is long
		// before anything refused it.
		if (hops > maxRegistrationSchemaRefHops) {
			return { facts: { cost: this.fail("ref_chain_too_long"), below: 0 }, judge: false };
		}
		const target = this.resolve(ref);
		if (!target.ok) {
			return { facts: { cost: this.fail("uncompilable"), below: 0 }, judge: false };
		}
		this.#onStack.add(ref);
		const facts = this.cost(target.node, hops);
		this.#onStack.delete(ref);
		// A walk cut short by the cost ceiling memoises a partial `below`, which cannot
		// produce a wrong accept: a saturated cost is maxRegistrationSchemaEvaluations+1,
		// so the document is refused as too complex whatever its chain length.
		this.#memo.set(ref, facts);
		return { facts, judge: true };
	}

	/**
	 * Follow a same-document reference. The scan has already refused anything not
	 * beginning with "#", so only three forms reach here: the whole document, an RFC
	 * 6901 pointer into it, and a `$anchor` name.
	 */
	resolve(ref: string): { node: unknown; ok: boolean } {
		const frag = ref.startsWith("#") ? ref.slice(1) : ref;
		if (frag === "") return { node: this.#root, ok: true };
		if (!frag.startsWith("/")) {
			const target = this.#anchors.get(frag);
			return { node: target, ok: this.#anchors.has(frag) };
		}
		let node: unknown = this.#root;
		for (const raw of frag.slice(1).split("/")) {
			const step = pointerStep(node, raw.replaceAll("~1", "/").replaceAll("~0", "~"));
			if (step === undefined) return { node: undefined, ok: false };
			node = step.node;
		}
		return { node, ok: true };
	}
}

/**
 * Bound how much work validating a payload can cost. The size and depth caps bound
 * the DOCUMENT and say nothing about this.
 */
export function checkEvaluationCost(doc: unknown): SchemaVerdict {
	const walker = new CostWalker(doc);
	const { cost } = walker.cost(doc, 0);
	if (walker.verdict !== "accepted") return walker.verdict;
	return cost > maxRegistrationSchemaEvaluations ? "too_complex" : "accepted";
}
