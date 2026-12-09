// Fail-path coverage for the build-gating doc guard. Without this, a refactor that
// silently stops the guard from biting (an over-broad allow, a regex that no longer
// matches, a swallowed throw) would pass CI. These tests assert it still bites.

import assert from "node:assert/strict";
import { test } from "node:test";
import { visit } from "unist-util-visit";
import { loadSchema } from "./proto-schema.mjs";
import { prepareSections, proseSections, rendersComment } from "./proto-section.mjs";
import {
	code,
	directive,
	file,
	heading,
	leafDirective,
	link,
	para,
	paragraph,
	root,
	t,
	texts,
} from "./remark-fixtures.mjs";
import remarkProto from "./remark-proto.mjs";

/**
 * @param {import("mdast").Root} tree
 * @param {string} [path] the page the tree is
 */
const run = (tree, path = "test.mdx") => {
	remarkProto()(tree, file(path));
	return tree;
};
/** A paragraph holding one inline-code reference. @param {string} value */
const ref = (value) => para(code(value));
/**
 * @param {import("mdast").Root} tree
 * @param {(n: import("mdast").Nodes) => boolean} pred
 */
const has = (tree, pred) => {
	let f = false;
	visit(tree, (n) => {
		if (pred(n)) f = true;
	});
	return f;
};

test("resolved reference is autolinked to its anchor", () => {
	const tree = run(ref("TransactionRequest.idempotency_key"));
	assert.ok(
		has(tree, (n) => n.type === "link" && n.url.includes("#transactionrequest")),
		"a real Message.field should become a link to the message heading",
	);
});

// The reference pages are discovered (reference/proto-*.mdx), and a symbol links to the
// page that documents IT — not to a hardcoded page. Before this, every fora.admin.v1 symbol
// resolved in the descriptor yet linked nowhere, and nothing noticed.
test("a symbol links to the page that documents it, per package", () => {
	const foraSym = run(ref("TransactionRequest"));
	assert.ok(
		has(foraSym, (n) => n.type === "link" && n.url === "/reference/proto-fora/#transactionrequest"),
		"a fora.v1 symbol links to the fora.v1 reference page",
	);

	const adminSym = run(ref("SetReportingPolicyRequest"));
	assert.ok(
		has(adminSym, (n) => n.type === "link" && n.url === "/reference/proto-admin/#setreportingpolicyrequest"),
		"a fora.admin.v1 symbol links to the admin reference page, not to proto-fora",
	);
});

test("an admin Service.Method resolves and links to the admin page", () => {
	const tree = run(ref("AdminService.SetTenantFeeRate"));
	assert.ok(
		has(tree, (n) => n.type === "link" && n.url === "/reference/proto-admin/#adminservice"),
		"a dotted Service.Method on a second package must resolve (no build failure) and link there",
	);
});

test("unknown member of a real proto type FAILS the build", () => {
	assert.throws(
		() => run(ref("TransactionRequest.bogus_field_zzz")),
		/unknown proto reference/,
		"the guard must throw on a known type with a nonexistent member",
	);
});

test("a Type.member whose type is not proto is left alone (no false positive)", () => {
	assert.doesNotThrow(() => run(ref("TenantCatalog.Lookup")));
});

test("a renamed/removed enum value (known enum prefix) FAILS the build", () => {
	assert.throws(
		() => run(ref("DENIAL_REASON_NONEXISTENT_XYZ")),
		/unknown proto reference/,
		"a token carrying a known enum prefix must resolve — rename-safety in manual tables too",
	);
});

test("a real prefixed enum value resolves and links", () => {
	const tree = run(ref("DELIVERY_METHOD_DIRECT"));
	assert.ok(has(tree, (n) => n.type === "link" && n.url.includes("#deliverymethod")));
});

test("a resolved symbol not documented on the reference page is not linked (heading-gating)", () => {
	// Timestamp is a real symbol (google.protobuf well-known type) but has no
	// section on the reference page — linking it would emit a dead anchor, so it
	// must resolve (no throw) yet stay plain inline code.
	const tree = run(ref("Timestamp"));
	assert.ok(!has(tree, (n) => n.type === "link"), "must not link to a nonexistent reference-page anchor");
	assert.ok(
		has(tree, (n) => n.type === "inlineCode" && n.value === "Timestamp"),
		"left as plain inline code",
	);
});

test("a non-proto ALL_CAPS token is left alone (no false positive)", () => {
	assert.doesNotThrow(() => run(ref("RFC_9421")));
});

test("ignore-listed historical reference does not fail", () => {
	assert.doesNotThrow(() => run(ref("Offer.quality")));
});

test("proto-enum directive expands to a table", () => {
	const tree = run(leafDirective("proto-enum", { name: "ObligationKind" }));
	assert.ok(
		has(tree, (n) => n.type === "table"),
		"directive should inject a table",
	);
	assert.ok(
		has(tree, (n) => n.type === "inlineCode" && n.value === "ATTRIBUTION"),
		"table should carry the enum values",
	);
});

test("proto-enum on an unknown enum fails the build", () => {
	assert.throws(() => run(leafDirective("proto-enum", { name: "NotARealEnum" })), /unknown enum/);
});

test("proto-message directive expands to a field table", () => {
	const tree = run(leafDirective("proto-message", { name: "DiscoveryResponse" }));
	assert.ok(
		has(tree, (n) => n.type === "table"),
		"directive should inject a table",
	);
	assert.ok(
		has(tree, (n) => n.type === "inlineCode" && n.value === "absence_reason"),
		"table should carry the field names",
	);
});

test("proto-message on an unknown message fails the build", () => {
	assert.throws(() => run(leafDirective("proto-message", { name: "NotARealMessage" })), /unknown message/);
});

test("proto-service directive expands to an RPC table", () => {
	const tree = run(leafDirective("proto-service", { name: "BrokerService" }));
	assert.ok(
		has(tree, (n) => n.type === "table"),
		"directive should inject a table",
	);
	assert.ok(
		has(tree, (n) => n.type === "inlineCode" && n.value === "Resolve"),
		"table should carry the RPC names",
	);
});

test("proto-service on an unknown service fails the build", () => {
	assert.throws(() => run(leafDirective("proto-service", { name: "NotARealService" })), /unknown service/);
});

test("proto-vocab directive renders the axis tokens", () => {
	const tree = run(leafDirective("proto-vocab", { axis: "function" }));
	assert.ok(
		has(tree, (n) => n.type === "inlineCode" && n.value === "ai-train"),
		"vocab tokens should render",
	);
	// Aliases come off the same descriptor option that generates the Aliases faces,
	// so a page can never list an alias the SDKs do not canonicalise.
	assert.ok(
		has(tree, (n) => n.type === "inlineCode" && n.value === "train-ai"),
		"vocab aliases should render",
	);
	const noAliases = run(leafDirective("proto-vocab", { axis: "pricing-unit" }));
	assert.ok(!has(noAliases, (n) => n.type === "emphasis"), "an axis without aliases renders no alias line");
});

// A section of a proto reference page shows the element's own proto comment, so the page
// never carries a hand copy of it that can drift from the proto.
// A reference page that proto-section-prose.json lists no section of.
const REFERENCE = "src/content/docs/reference/proto-test.mdx";
/**
 * Whether a rendered tree carries `text` in some text node.
 * @param {import("mdast").Root} tree
 * @param {string} text
 */
const shows = (tree, text) => texts(tree).some((v) => v.includes(text));
const scopeLabel = directive("proto-message", { name: "ScopeLabel" });
const SCOPE_LABEL_DOC = "Display only: it grants nothing.";
const pointer = paragraph(
	t("See "),
	link("/protocol/authentication/#issuing-entitlements", t("Issuing entitlements")),
	t("."),
);

test("a reference page renders a message's own comment above its table", () => {
	const tree = run(root(heading("ScopeLabel"), structuredClone(scopeLabel)), REFERENCE);
	assert.ok(shows(tree, SCOPE_LABEL_DOC), "the ScopeLabel comment should render");
	const kinds = tree.children.map((n) => n.type);
	assert.ok(kinds.indexOf("paragraph") < kinds.indexOf("table"), "the comment renders above the table");
});

test("a reference page renders an enum's own comment", () => {
	const tree = run(
		root(heading("IssuanceStatus"), directive("proto-enum", { name: "IssuanceStatus", numbers: "" })),
		REFERENCE,
	);
	assert.ok(shows(tree, "IssueEntitlements"), "the IssuanceStatus comment should render");
});

test("the comment drops the proto file's banner lines", () => {
	const tree = run(
		root(heading("EntitlementService"), directive("proto-service", { name: "EntitlementService" })),
		REFERENCE,
	);
	assert.ok(shows(tree, "issuance and subscription status"), "the service comment renders");
	assert.ok(!texts(tree).some((v) => /={3,}/.test(v)), "no banner line renders");
});

test("a guide page renders the table alone", () => {
	assert.ok(
		!shows(run(root(structuredClone(scopeLabel)), "src/content/docs/protocol/authentication.mdx"), SCOPE_LABEL_DOC),
	);
});

test("prose beside a directive that renders the comment fails the build", () => {
	const message = root(
		heading("ScopeLabel"),
		paragraph(t("A display name for one scope.")),
		structuredClone(scopeLabel),
	);
	assert.throws(() => run(message, REFERENCE), /restates the proto comment/);
	const enumeration = root(
		heading("IssuanceStatus"),
		paragraph(t("Why an issuer answered.")),
		directive("proto-enum", { name: "IssuanceStatus" }),
	);
	assert.throws(() => run(enumeration, REFERENCE), /restates the proto comment/);
});

test("a See pointer beside a directive that renders the comment passes, and only with a link", () => {
	assert.doesNotThrow(() =>
		run(root(heading("ScopeLabel"), structuredClone(pointer), structuredClone(scopeLabel)), REFERENCE),
	);
	const longer = paragraph(...structuredClone(pointer).children, t(" It grants nothing."));
	assert.throws(() => run(root(heading("ScopeLabel"), longer, structuredClone(scopeLabel)), REFERENCE), /restates/);
	const unlinked = paragraph(t("See Issuing entitlements."));
	assert.throws(() => run(root(heading("ScopeLabel"), unlinked, structuredClone(scopeLabel)), REFERENCE), /restates/);
});

// The sections that keep hand prose are listed in proto-section-prose.json. A listed section
// renders its table alone, and the list only shrinks: an entry with no prose left or no
// section fails the build, and this count is lowered with each entry removed.
const LISTED = new Set(["proto-test#requester"]);
const requester = () => directive("proto-message", { name: "Requester" });

test("a listed section keeps its prose and renders the table alone", () => {
	const node = requester();
	const tableOnly = prepareSections(
		root(heading("Requester"), paragraph(t("Hand-written prose.")), node),
		REFERENCE,
		LISTED,
	);
	assert.ok(!rendersComment(node, REFERENCE, tableOnly), "the listed section's directive renders its table alone");
});

test("a listed section with no prose left fails the build", () => {
	assert.throws(() => prepareSections(root(heading("Requester"), requester()), REFERENCE, LISTED), /no prose left/);
});

test("a listed section that no longer exists fails the build", () => {
	assert.throws(
		() => prepareSections(root(heading("ScopeLabel"), structuredClone(scopeLabel)), REFERENCE, LISTED),
		/no such section/,
	);
});

// The real list, through the plugin: a proto-fora page that holds every listed section with
// hand prose builds, and none of those sections renders its element's comment.
test("every listed section of a reference page renders its table alone", () => {
	const { messages, enums, services, docs } = loadSchema();
	/** @type {[string, string][]} */
	const kinds = [
		...Object.keys(messages).map((n) => /** @type {[string, string]} */ ([n, "proto-message"])),
		...Object.keys(enums).map((n) => /** @type {[string, string]} */ ([n, "proto-enum"])),
		...Object.keys(services).map((n) => /** @type {[string, string]} */ ([n, "proto-service"])),
	];
	const listed = [...proseSections()].filter((k) => k.startsWith("proto-fora#")).map((k) => k.slice(11));
	const elements = listed.map((slug) => kinds.find(([n]) => n.toLowerCase() === slug));
	assert.ok(elements.every(Boolean), "every listed slug names a proto element");
	const present = /** @type {[string, string][]} */ (elements);
	const tree = root(
		...present.flatMap(([n, kind]) => [heading(n), paragraph(t("Hand-written prose.")), directive(kind, { name: n })]),
	);
	run(tree, "src/content/docs/reference/proto-fora.mdx");
	const firstLines = present.map(([n]) => (docs[n] ?? "").trim().split("\n")[0]?.trim() ?? "").filter((l) => l);
	assert.ok(!firstLines.some((l) => shows(tree, l)), "no listed section renders its element's comment");
});

test("a proto-vocab directive is rendered content, not prose", () => {
	const tree = root(heading("ScopeLabel"), structuredClone(scopeLabel), directive("proto-vocab", { axis: "function" }));
	assert.doesNotThrow(() => run(tree, REFERENCE));
});

test("the list of sections that keep prose only shrinks", () => {
	assert.equal(proseSections().size, 90, "lower this count when a section leaves the list; never raise it");
});
