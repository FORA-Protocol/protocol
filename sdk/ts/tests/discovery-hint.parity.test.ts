// Replay of the shared discovery-hint corpus against the Go oracle.
//
// Each `parse` row is fed to parseDiscoveryHint through a fetch `Headers` built
// from the row's ordered [name, value] pairs, which is what an agent holds after
// a real fetch. Each `reconcile` row parses the same way and then checks the
// hinted Exchange against the domains the publisher manifest lists. Pinned to
// discovery-hint-vectors.json.

import { describe } from "vitest";
import vectorsFile from "../../go/helpers/testdata/discovery-hint-vectors.json";
import { utf8Bytes } from "../src/base64url.ts";
import { type DiscoveryHint, parseDiscoveryHint, reconcileDiscoveryHint } from "../src/discovery-hint.ts";
import { ContentRulesHeader, ExchangeHeader } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { EXCHANGE_HOST } from "./harness/client.ts";
import { ACCEPTED } from "./harness/corpus.ts";
import { expect, test } from "./harness/test.ts";

type Expected = {
	content_rules: string;
	content_rules_state: string;
	exchange: string;
	exchange_state: string;
};
type ParseVector = {
	name: string;
	status: number;
	headers: [string, string][];
	outcome: string;
	expected: Expected;
};
type ReconcileVector = {
	name: string;
	status: number;
	headers: [string, string][];
	listed: string[];
	outcome: string;
	expected_agreement: string;
};
type DiscoveryHintFile = {
	header_names: { content_rules: string; exchange: string };
	parse: ParseVector[];
	reconcile: ReconcileVector[];
};

const doc = vectorsFile as DiscoveryHintFile;

// A received header value is a byte string, so a non-ASCII row reaches Headers
// as its UTF-8 bytes read one per character, the way undici hands a raw header to
// Headers. Decoding back gives the string the Go oracle saw.
const toByteString = (v: string): string => String.fromCharCode(...utf8Bytes(v));
const fromByteString = (v: string): string => new TextDecoder().decode(Uint8Array.from(v, (c) => c.charCodeAt(0)));

function headersOf(pairs: [string, string][]): Headers {
	const h = new Headers();
	for (const [name, value] of pairs) {
		h.append(name, toByteString(value));
	}
	return h;
}

/** The hint in the corpus's vocabulary, where an unset value is "". */
function asExpected(hint: DiscoveryHint): Expected {
	return {
		content_rules: hint.contentRules === undefined ? "" : fromByteString(hint.contentRules),
		content_rules_state: hint.contentRulesState,
		exchange: hint.exchange === undefined ? "" : fromByteString(hint.exchange),
		exchange_state: hint.exchangeState,
	};
}

describe("discovery-hint corpus", () => {
	test("names the headers the constants name", () => {
		expect(doc.header_names).toEqual({ content_rules: ContentRulesHeader, exchange: ExchangeHeader });
	});

	test("exercises every state and every agreement", () => {
		const states = new Set(doc.parse.flatMap((v) => [v.expected.content_rules_state, v.expected.exchange_state]));
		expect([...states].sort()).toEqual(["absent", "malformed", "valid"]);
		const agreements = new Set(doc.reconcile.map((v) => v.expected_agreement));
		expect([...agreements].sort()).toEqual(["listed", "no_exchange", "unlisted"]);
	});

	for (const v of doc.parse) {
		test(`parse: ${v.name}`, () => {
			expect(asExpected(parseDiscoveryHint(v.status, headersOf(v.headers)))).toEqual(v.expected);
			// Parsing answers; it never refuses.
			expect(v.outcome).toBe(ACCEPTED);
		});
	}

	for (const v of doc.reconcile) {
		test(`reconcile: ${v.name} → ${v.expected_agreement}`, () => {
			const hint = parseDiscoveryHint(v.status, headersOf(v.headers));
			expect(reconcileDiscoveryHint(hint, v.listed)).toBe(v.expected_agreement);
			expect(v.outcome).toBe(ACCEPTED);
		});
	}

	test("reads the headers of a real 403 Response", () => {
		const resp = Answer.bytes("", 403, {
			"X-Content-Rules": "https://publisher.example/.well-known/fora.json",
			"X-FORA-Exchange": EXCHANGE_HOST,
		}).response();
		const hint = parseDiscoveryHint(resp.status, resp.headers);
		expect(hint).toEqual({
			contentRules: "https://publisher.example/.well-known/fora.json",
			contentRulesState: "valid",
			exchange: EXCHANGE_HOST,
			exchangeState: "valid",
		});
		expect(reconcileDiscoveryHint(hint, [EXCHANGE_HOST])).toBe("listed");
		expect(reconcileDiscoveryHint(hint, ["other-exchange.example"])).toBe("unlisted");
	});

	test("trims a hand-written reader's value the way Headers does", () => {
		const reader = { get: (n: string) => (n.toLowerCase() === "x-fora-exchange" ? ` ${EXCHANGE_HOST}\t` : null) };
		const hint = parseDiscoveryHint(403, reader);
		expect(hint.exchange).toBe(EXCHANGE_HOST);
		expect(hint.contentRulesState).toBe("absent");
	});
});
