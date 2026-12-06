// Endpoint-rule parity (TypeScript side): which endpoint a well-known manifest is
// allowed to advertise, against the Go oracle
// (sdk/go/internal/endpointrule + resolvers/endpointresolver.go).
//
// Mirrors the Python sibling sdk/python/tests/test_endpoint_vet_parity.py.
//
// The rule is not the sum of its parts, which is why it has a corpus of its own
// beside host-rule-vectors.json: an endpoint can be perfectly anchored and still
// be one no consumer may dial. The credential cases are the reason. A consumer
// that refuses only the spelled-out https://user:pass@host form has refused a
// spelling, not a credential — the same value with no scheme is what a plain URL
// parse reads as something other than an authority, and it reaches the anchor
// check as the very host it claims to be.
//
// Driven through the RESOLVER rather than a private predicate, because that is
// where the rule runs and what a consumer actually calls. The fetch is stubbed to
// a manifest carrying the vector's endpoint, so each case exercises the bare-host
// check, the decode and the vet, and nothing else.
import { describe } from "vitest";
import vectorsFile from "../../go/resolvers/testdata/endpoint-vet-vectors.json";
import { createWellKnownEndpointResolver, EndpointRefused } from "../resolvers/index.ts";
import { endpointRefusal } from "../src/endpoint-rule.ts";
import { isBareHost } from "../src/hosts.ts";
import { Answer } from "./harness/answers.ts";
import { rejection } from "./harness/client.ts";
import type { OwnClient } from "./harness/clients.ts";
import { ACCEPTED, refusalOutcome, rows } from "./harness/corpus.ts";
import { MANIFEST_HEADERS, manifestJson } from "./harness/origin.ts";
import type { Peer } from "./harness/peers.ts";
import { expect, test } from "./harness/test.ts";

type EndpointVetVector = (typeof vectorsFile.endpoint_vet)[number];

const vetCases = rows<EndpointVetVector>("endpoint-vet");
const doc = vectorsFile;

/** Resolve the vector's host against a manifest that advertises its endpoint: the peer serves
 * the manifest, and the own client dials it for the vector's host. */
function resolveServing(v: EndpointVetVector, peer: Peer, own: OwnClient): Promise<string> {
	peer.answer(Answer.bytes(manifestJson(v.endpoint), 200, MANIFEST_HEADERS));
	return createWellKnownEndpointResolver({ fetch: own.fetch }).resolveEndpoint(v.host);
}

const refused = doc.endpoint_vet.filter((v) => v.outcome !== ACCEPTED);
const accepted = doc.endpoint_vet.filter((v) => v.outcome === ACCEPTED);

/** Whether a vector's SERVING host is a value a caller could legitimately pass. */
function servingHostIsUsable(host: string): boolean {
	try {
		return isBareHost(host);
	} catch {
		return false;
	}
}

// The two faults a refused vector can carry, split by DATA rather than by name. An
// unusable serving host is the caller's own argument, refused before any fetch; every
// other refusal is a verdict on what the Exchange advertised.
const refusedByTheRule = refused.filter((v) => servingHostIsUsable(v.host));
const refusedBeforeTheFetch = refused.filter((v) => !servingHostIsUsable(v.host));

describe("sdk/ts endpoint rule matches the sdk/go oracle vectors", () => {
	test("both partitions of the corpus are non-empty", () => {
		expect(refused.length).toBeGreaterThan(0);
		expect(accepted.length).toBeGreaterThan(0);
	});

	// The pure rule, row by row: endpointRefusal returns the RefusalError the corpus names, or
	// nothing for an endpoint the rule lets through.
	test.for(vetCases)("$pointer: endpointRefusal reports the row's outcome", ({ row }) => {
		expect(refusalOutcome(endpointRefusal(row.host, row.endpoint))).toBe(row.outcome);
	});

	// One vector carries an unusable serving host, and the split below is only honest
	// while that stays true. A second one arriving silently would move a verdict on
	// the Exchange's answer into the branch that does not require EndpointRefused,
	// which is the assertion this file exists to make.
	test("the caller-fault partition stays the exception it is written as", () => {
		expect(refusedBeforeTheFetch).toHaveLength(1);
		expect(refusedByTheRule).toHaveLength(refused.length - 1);
	});

	for (const v of accepted) {
		test(`endpointVet ${v.name} is handed back`, async ({ peer, ownClient }) => {
			expect(await resolveServing(v, peer, ownClient(peer))).toBe(v.endpoint);
		});
	}

	// The exact class IS pinned, positively. Excluding two wrong classes cannot
	// preserve the verdict this branch adds: EndpointRefused is FINAL, distinct from
	// "no endpoint advertised" and from a transport failure precisely so a caller
	// classifying retryability reads it as a decision. A test that accepts anything
	// else would stay green while that distinction was erased — and, here, would
	// count a TypeError from a crash as a refusal.
	for (const v of refusedByTheRule) {
		test(`endpointVet ${v.name} is refused by the rule`, async ({ peer, ownClient }) => {
			const err = await rejection(resolveServing(v, peer, ownClient(peer)), EndpointRefused);
			expect(refusalOutcome(err)).toBe(v.outcome);
		});
	}

	// The one fault that is NOT a verdict on the Exchange: the caller's own argument
	// is not a host, so nothing was fetched and there is nothing to have a verdict
	// on. It is the plain invalid-host throw isBareHost itself raises, and it must
	// not be dressed up as a refusal of the manifest.
	for (const v of refusedBeforeTheFetch) {
		test(`endpointVet ${v.name} is the caller's fault, not the Exchange's`, async ({ peer, ownClient }) => {
			const err = await rejection(resolveServing(v, peer, ownClient(peer)), Error);
			expect(err).not.toBeInstanceOf(EndpointRefused);
			expect(err.message).toMatch(/not a usable host/);
		});
	}
});
