// What the Licensing Core explorer (components/LicensingExplorer.astro) shows of a license:
// the term as colored YAML, the RSL and CoMP declarations as colored text, and the
// clause-by-clause status of a license in each standard.
import type { Lic, Term } from "../data/licensing-core-licenses";
import { STANDARDS, STATUSES, type Standard, type Status, VIEWS, type View } from "../data/licensing-core-views";

const esc = (v: string) => v.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const k = (v: string) => `<span class="tk">${v}</span>`;
const e = (v: string) => `<span class="te">${esc(v)}</span>`;
const s = (v: string) => `<span class="ts">"${esc(v)}"</span>`;
const n = (v: string | number) => {
	if (typeof v === "number") return `<span class="tn">${v}</span>`;
	if (/^[0-9.]+$/.test(v)) return `<span class="ts">"${v}"</span>`;
	return /^[A-Z_]+$/.test(v) ? e(v) : s(v);
};
const list = (xs: string[]) => `[${xs.map((x) => s(x)).join(", ")}]`;

function yamlRestrictions(restrictions: NonNullable<Term["restrictions"]>): string[] {
	const out = [`${k("restrictions")}:`];
	for (const r of restrictions) {
		out.push(`  - ${k("kind")}: ${e(r.kind)}`);
		if (r.permitted) out.push(`    ${k("permitted")}: ${list(r.permitted)}`);
		if (r.prohibited) out.push(`    ${k("prohibited")}: ${list(r.prohibited)}`);
	}
	return out;
}

function yamlQuotas(quotas: NonNullable<Term["quotas"]>): string[] {
	const out = [`${k("quotas")}:`];
	for (const q of quotas)
		out.push(`  - { ${k("metric")}: ${s(q.metric)}, ${k("limit")}: ${n(q.limit)}, ${k("window")}: ${e(q.window)} }`);
	return out;
}

function yamlObligations(obligations: NonNullable<Term["obligations"]>): string[] {
	const out = [`${k("obligations")}:`];
	for (const o of obligations) {
		out.push(`  - ${k("kind")}: ${e(o.kind)}`);
		out.push(`    ${k("trigger")}: ${e(o.trigger)}`);
		if (o.scope_license) out.push(`    ${k("scope_license")}: { ${k("id")}: ${s(o.scope_license)} }`);
		if (o.detail) out.push(`    ${k("detail")}: ${s(o.detail)}`);
	}
	return out;
}

/** The term as an agent reads it, compact YAML with syntax colors. */
export function termYaml(t: Term): string {
	const out = [`${k("semantics")}: ${e(t.semantics)}`];
	if (t.license) {
		out.push(`${k("license")}:`);
		for (const [key, v] of Object.entries(t.license)) out.push(`  ${k(key)}: ${s(v)}`);
	}
	if (t.scopes) out.push(`${k("scopes")}: ${list(t.scopes)}`);
	if (t.restrictions?.length) out.push(...yamlRestrictions(t.restrictions));
	if (t.quotas?.length) out.push(...yamlQuotas(t.quotas));
	out.push(`${k("pricing")}:`);
	for (const [key, v] of Object.entries(t.pricing)) out.push(`  ${k(key)}: ${n(v)}`);
	if (t.obligations?.length) out.push(...yamlObligations(t.obligations));
	return out.join("\n");
}

// Comments are wrapped last, so the attribute pattern never sees class="tc".
export const xmlHtml = (src: string) =>
	esc(src)
		.replace(/([\w:-]+)=("[^"]*")/g, '<span class="tk">$1</span>=<span class="ts">$2</span>')
		.replace(/(&lt;\/?)([\w:]+)/g, '$1<span class="te">$2</span>')
		.replace(/(&lt;!--[\s\S]*?--&gt;)/g, '<span class="tc">$1</span>');

export const jsonHtml = (src: string) =>
	esc(src)
		.replace(/"([^"]+)":/g, '<span class="tk">"$1"</span>:')
		.replace(/: "([^"]*)"/g, ': <span class="ts">"$1"</span>')
		.replace(/(: |\[|, )(-?[0-9.]+)/g, '$1<span class="tn">$2</span>');

/** Row text marks identifiers with backticks; they render as <code>, everything else as escaped text. */
export const codeSplit = (t: string) => t.split("`").map((p, j) => ({ p, code: j % 2 === 1 }));

const STATUS_ORDER: Status[] = ["maps", "differs", "linked", "none"];

/** The declaration of license `id` in the standard `st`. */
export function viewOf(id: string, st: Standard["id"]): View {
	const view = VIEWS[id]?.[st];
	if (!view) throw new Error(`licensing-core-views: no ${st} view for ${id}`);
	return view;
}

/** How many of a license's clauses each status covers in a standard, for the statuses that occur. */
export const counts = (id: string, st: Standard["id"]) =>
	STATUS_ORDER.map((status) => ({
		k: status,
		n: viewOf(id, st).rows.filter((r) => r.status === status).length,
	})).filter((c) => c.n);

/** A license's clauses, each with how the standard `st` says it. */
export function clauseRows(l: Lic, st: Standard["id"]) {
	const v = viewOf(l.id, st);
	return l.rows.map((row, i) => {
		const std = v.rows[i];
		if (!std) throw new Error(`licensing-core-views: ${l.id}/${st} has no row ${i}`);
		return { row, std };
	});
}

function checkView(l: Lic, st: Standard) {
	const v = viewOf(l.id, st.id);
	if (v.rows.length !== l.rows.length)
		throw new Error(
			`licensing-core-views: ${l.id}/${st.id} has ${v.rows.length} rows, the license has ${l.rows.length}`,
		);
	for (const t of [...v.rows.map((r) => r.text), v.takeaway]) {
		if (!t.trim()) throw new Error(`licensing-core-views: ${l.id}/${st.id} has an empty row or takeaway`);
		if ((t.match(/`/g) ?? []).length % 2)
			throw new Error(`licensing-core-views: ${l.id}/${st.id} has an unclosed backtick: ${t}`);
	}
	for (const r of v.rows)
		if (!(r.status in STATUSES))
			throw new Error(`licensing-core-views: ${l.id}/${st.id} has an unknown status ${r.status}`);
}

/** Refuse a build where a license lacks its RSL or CoMP view, or a view has the wrong rows. */
export function checkViews(licenses: Lic[]) {
	for (const l of licenses) for (const st of STANDARDS) checkView(l, st);
}
