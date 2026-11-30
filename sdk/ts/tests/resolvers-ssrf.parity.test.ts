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
//   sdk/go/resolvers/testdata/ssrf-scheme-vectors.json   {vectors:[{name,scheme,allowed}]}
//     deny-by-default scheme allowlist: only http/https may be dialed.
//   sdk/go/resolvers/testdata/ssrf-redirect-vectors.json and ssrf-hostset-vectors.json
//     the redirect-depth cap and the any-reserved rule over a host's addresses.
//
// The corpora are read-only; do NOT edit them here.

import { describe, expect, it } from "vitest";
import addressVectorsFile from "../../go/resolvers/testdata/ssrf-address-vectors.json";
import hostsetVectorsFile from "../../go/resolvers/testdata/ssrf-hostset-vectors.json";
import redirectVectorsFile from "../../go/resolvers/testdata/ssrf-redirect-vectors.json";
import schemeVectorsFile from "../../go/resolvers/testdata/ssrf-scheme-vectors.json";
import { allowedScheme, blockedAddress, redirectChainRefused } from "../resolvers/ssrf.ts";

type AddressVector = { name: string; addr: string; outcome: string };
type AddressVectorsFile = { vectors: AddressVector[] };
type SchemeVector = { name: string; scheme: string; allowed: boolean };
type SchemeVectorsFile = { vectors: SchemeVector[] };
type RedirectVector = { name: string; hops: number; refused: boolean };
type RedirectVectorsFile = { vectors: RedirectVector[] };
type HostsetVector = { name: string; addrs: string[]; blocked: boolean };
type HostsetVectorsFile = { vectors: HostsetVector[] };

const addressVectors = (addressVectorsFile as AddressVectorsFile).vectors;
const schemeVectors = (schemeVectorsFile as SchemeVectorsFile).vectors;
const redirectVectors = (redirectVectorsFile as RedirectVectorsFile).vectors;
const hostsetVectors = (hostsetVectorsFile as HostsetVectorsFile).vectors;

describe("blockedAddress passes every address the sdk/go ssrf-address-vectors oracle accepts", () => {
	const accepted = addressVectors.filter((v) => v.outcome === "accepted");
	it("the corpus has an accepted row (guard against vacuous parity)", () => {
		expect(accepted.length).toBeGreaterThan(0);
	});

	for (const v of accepted) {
		it(`${v.name} (${v.addr}) is accepted`, () => {
			expect(blockedAddress(v.addr)).toBe(false);
		});
	}
});

describe("allowedScheme matches the sdk/go ssrf-scheme-vectors oracle", () => {
	it("scheme vector set is non-empty (guard against vacuous parity)", () => {
		expect(schemeVectors.length).toBeGreaterThan(0);
	});

	for (const v of schemeVectors) {
		it(`${v.name} (${v.scheme}) allowed === ${v.allowed}`, () => {
			expect(allowedScheme(v.scheme)).toBe(v.allowed);
		});
	}
});

describe("redirectChainRefused matches the sdk/go ssrf-redirect-vectors oracle", () => {
	it("redirect vector set is non-empty (guard against vacuous parity)", () => {
		expect(redirectVectors.length).toBeGreaterThan(0);
	});

	for (const v of redirectVectors) {
		it(`${v.name} (hops=${v.hops}) refused === ${v.refused}`, () => {
			expect(redirectChainRefused(v.hops)).toBe(v.refused);
		});
	}
});

describe("the multi-address any-reserved rule matches the sdk/go ssrf-hostset-vectors oracle", () => {
	it("host-set vector set is non-empty (guard against vacuous parity)", () => {
		expect(hostsetVectors.length).toBeGreaterThan(0);
	});

	for (const v of hostsetVectors) {
		it(`${v.name} (${v.addrs.join(",")}) blocked === ${v.blocked}`, () => {
			// Fail closed if ANY resolved address is reserved — the whole-set verdict the
			// guarded connector applies before pinning.
			expect(v.addrs.some((a) => blockedAddress(a))).toBe(v.blocked);
		});
	}
});
