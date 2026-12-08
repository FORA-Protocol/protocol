// Fail-path coverage for the build-gating doc guard. Without this, a refactor that
// silently stops the guard from biting (an over-broad allow, a regex that no longer
// matches, a swallowed throw) would pass CI. These tests assert it still bites.

import assert from "node:assert/strict";
import { test } from "node:test";
import { visit } from "unist-util-visit";
import { code, file, leafDirective, para, t, texts } from "./remark-fixtures.mjs";
import remarkProto from "./remark-proto.mjs";

/** @param {import("mdast").Root} tree */
const run = (tree) => {
	remarkProto()(tree, file("test.mdx"));
	return tree;
};
/** A paragraph holding one inline-code reference. @param {string} value */
const ref = (value) => para(code(value));
const directive = leafDirective;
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
	const tree = run(directive("proto-enum", { name: "ObligationKind" }));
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
	assert.throws(() => run(directive("proto-enum", { name: "NotARealEnum" })), /unknown enum/);
});

test("proto-message directive expands to a field table", () => {
	const tree = run(directive("proto-message", { name: "DiscoveryResponse" }));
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
	assert.throws(() => run(directive("proto-message", { name: "NotARealMessage" })), /unknown message/);
});

test("proto-service directive expands to an RPC table", () => {
	const tree = run(directive("proto-service", { name: "BrokerService" }));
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
	assert.throws(() => run(directive("proto-service", { name: "NotARealService" })), /unknown service/);
});

test("proto-vocab directive renders the axis tokens", () => {
	const tree = run(directive("proto-vocab", { axis: "function" }));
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
	const noAliases = run(directive("proto-vocab", { axis: "pricing-unit" }));
	assert.ok(!has(noAliases, (n) => n.type === "emphasis"), "an axis without aliases renders no alias line");
});

// A section of a proto reference page shows the element's own proto comment, so the page
// never carries a hand copy of it that can drift from the proto.
const REFERENCE = "src/content/docs/reference/proto-fora.mdx";
/**
 * @param {string} path
 * @param {import("mdast").Root} tree
 */
const runAt = (path, tree) => {
	remarkProto()(tree, file(path));
	return tree;
};
/** @param {...import("mdast").RootContent} children @returns {import("mdast").Root} */
const page = (...children) => ({ type: "root", children });
/** @param {string} value @returns {import("mdast").Heading} */
const heading = (value) => ({ type: "heading", depth: 3, children: [t(value)] });
/** @param {Record<string, string>} attributes @returns {import("mdast").RootContent} */
const scopeLabel = (attributes = {}) => ({
	type: "leafDirective",
	name: "proto-message",
	attributes: { name: "ScopeLabel", ...attributes },
	children: [],
});
/** @param {import("mdast").Root} tree */
const rendersScopeLabelComment = (tree) => texts(tree).some((v) => v.includes("Display only: it grants nothing."));

test("a reference page renders the message's own comment above its table", () => {
	const tree = runAt(REFERENCE, page(heading("ScopeLabel"), scopeLabel()));
	assert.ok(rendersScopeLabelComment(tree), "the ScopeLabel comment should render");
	const kinds = tree.children.map((n) => n.type);
	assert.ok(kinds.indexOf("paragraph") < kinds.indexOf("table"), "the comment renders above the table");
});

test("the comment drops the proto file's banner lines", () => {
	const tree = runAt(
		REFERENCE,
		page(heading("EntitlementService"), leafDirective("proto-service", { name: "EntitlementService" }).children[0]),
	);
	assert.ok(
		texts(tree).some((v) => v.includes("issuance and subscription status")),
		"the service comment renders",
	);
	assert.ok(!texts(tree).some((v) => /={3,}/.test(v)), "no banner line renders");
});

test("nodoc and a guide page render the table alone", () => {
	assert.ok(!rendersScopeLabelComment(runAt(REFERENCE, page(heading("ScopeLabel"), scopeLabel({ nodoc: "" })))));
	assert.ok(!rendersScopeLabelComment(runAt("src/content/docs/protocol/authentication.mdx", page(scopeLabel()))));
});

test("prose beside a directive that renders the comment fails the build", () => {
	const restated = page(heading("ScopeLabel"), para(t("A display name for one scope.")).children[0], scopeLabel());
	assert.throws(() => runAt(REFERENCE, restated), /restates the proto comment/);
	const marked = page(
		heading("ScopeLabel"),
		para(t("A display name for one scope.")).children[0],
		scopeLabel({ nodoc: "" }),
	);
	assert.doesNotThrow(() => runAt(REFERENCE, marked));
});

test("a See pointer beside a directive that renders the comment passes", () => {
	/** @type {import("mdast").Paragraph} */
	const pointer = {
		type: "paragraph",
		children: [
			t("See "),
			{ type: "link", url: "/protocol/authentication/#issuing-entitlements", children: [t("Issuing entitlements")] },
			t("."),
		],
	};
	assert.doesNotThrow(() => runAt(REFERENCE, page(heading("ScopeLabel"), pointer, scopeLabel())));
	/** @type {import("mdast").Paragraph} */
	const longer = { ...pointer, children: [...pointer.children, t(" It grants nothing.")] };
	assert.throws(
		() => runAt(REFERENCE, page(heading("ScopeLabel"), longer, scopeLabel())),
		/restates the proto comment/,
	);
});
