// SSRF guard parity (TypeScript side): the shared adversarial corpora are the oracle.
// sdk/go emits them and every SDK consumes them. This file holds the classifier and the
// predicates to the rows a guarded fetch cannot replay; the refused address rows are
// replayed through the guarded fetch (resolvers-guard-always-on.test.ts), as URL literals
// and as a resolver's answer written exactly as the corpus writes it, and those replays
// fail if a prefix, an IPv6 zone strip or a v4-mapped/NAT64 unwrap is missing.
//
//   sdk/go/resolvers/testdata/ssrf-address-vectors.json  {vectors:[{name,addr,outcome}]}
//     hostile/benign resolved addresses (zoned IPv6, v4-mapped, NAT64, 6to4,
//     IPv4-compatible, CGNAT, TEST-NETs) and the guard's outcome for each. The
//     accepted rows are public addresses, which a guarded fetch would dial, so they
//     are replayed here at blockedAddress, which fails if a prefix refuses a public
//     address.
//   sdk/go/resolvers/testdata/ssrf-scheme-vectors.json   {vectors:[{name,scheme,port,outcome}]}
//     deny-by-default http/https allowlist (allowedScheme), replayed here at allowedScheme;
//     the guarded fetch narrows it to https alone. It is also replayed at the request URL of
//     createWellKnownKeyResolver's default client, at a live peer; the same allowlist at a
//     redirect hop, with the step down from https to plaintext http, is the redirect-scheme
//     corpus, replayed through live redirects. Both replays are in
//     resolvers-guarded-redirects.peer.test.ts.
//   sdk/go/resolvers/testdata/ssrf-redirect-vectors.json and ssrf-hostset-vectors.json
//     the redirect-depth cap and the any-reserved rule over a host's addresses. The redirect
//     corpus is also replayed by its token through createGuardedFetch
//     (resolvers-guarded-redirects.peer.test.ts).
//
// The corpora are read-only; do NOT edit them here.

import { describe } from "vitest";
import hostsetVectorsFile from "../../go/resolvers/testdata/ssrf-hostset-vectors.json";
import { allowedScheme, blockedAddress, redirectChainRefused } from "../resolvers/ssrf.ts";
import { ACCEPTED, ACCEPTED_ROWS, cases, expectedOutcome, REDIRECT_CHAINS, SCHEME_ROWS } from "./harness/corpus.ts";
import { expect, test } from "./harness/test.ts";

type HostsetVector = { name: string; addrs: string[]; blocked: boolean };
type HostsetVectorsFile = { vectors: HostsetVector[] };

const hostsetVectors = (hostsetVectorsFile as HostsetVectorsFile).vectors;

describe("blockedAddress passes every address the sdk/go ssrf-address-vectors oracle accepts", () => {
	test("the corpus has an accepted row (guard against vacuous parity)", () => {
		expect(ACCEPTED_ROWS.length).toBeGreaterThan(0);
	});

	for (const { pointer, row } of ACCEPTED_ROWS) {
		test(`${pointer} (${row.addr}) is accepted`, () => {
			expect(blockedAddress(row.addr)).toBe(false);
		});
	}
});

describe("allowedScheme matches the sdk/go ssrf-scheme-vectors oracle", () => {
	test("scheme vector set is non-empty (guard against vacuous parity)", () => {
		expect(SCHEME_ROWS.length).toBeGreaterThan(0);
	});

	for (const { pointer, row } of cases("ssrf-scheme", SCHEME_ROWS)) {
		test(`${pointer} (${row.scheme}) is ${row.outcome}`, () => {
			expect(allowedScheme(row.scheme)).toBe(expectedOutcome(pointer, row.outcome) === ACCEPTED);
		});
	}
});

describe("redirectChainRefused matches the sdk/go ssrf-redirect-vectors oracle", () => {
	test("redirect vector set is non-empty (guard against vacuous parity)", () => {
		expect(REDIRECT_CHAINS.length).toBeGreaterThan(0);
	});

	for (const { pointer, row } of cases("ssrf-redirect", REDIRECT_CHAINS)) {
		test(`${pointer} (hops=${row.hops}) is ${row.outcome}`, () => {
			expect(redirectChainRefused(row.hops)).toBe(row.outcome !== ACCEPTED);
		});
	}
});

describe("the multi-address any-reserved rule matches the sdk/go ssrf-hostset-vectors oracle", () => {
	test("host-set vector set is non-empty (guard against vacuous parity)", () => {
		expect(hostsetVectors.length).toBeGreaterThan(0);
	});

	for (const v of hostsetVectors) {
		test(`${v.name} (${v.addrs.join(",")}) blocked === ${v.blocked}`, () => {
			// Fail closed if ANY resolved address is reserved — the whole-set verdict the
			// guarded connector applies before pinning.
			expect(v.addrs.some((a) => blockedAddress(a))).toBe(v.blocked);
		});
	}
});
