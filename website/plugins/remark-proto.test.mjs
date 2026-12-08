// Fail-path coverage for the build-gating doc guard. Without this, a refactor that
// silently stops the guard from biting (an over-broad allow, a regex that no longer
// matches, a swallowed throw) would pass CI. These tests assert it still bites.

import assert from "node:assert/strict";
import { test } from "node:test";
import { visit } from "unist-util-visit";
import { code, file, leafDirective, para } from "./remark-fixtures.mjs";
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
