// Replays resolver-default-vectors.json: which transport each resolver face takes when
// the caller injects none, and what that default does with each target.
//
// The Go oracle (sdk/go/resolvers/gen_resolver_default_vectors_test.go) emits every row
// by driving its own face against a real listener, so the outcomes are Go's observed
// behaviour, not a table written by hand. Each row carries the scheme it dials, and the
// corpus carries the license digest, so this replay keeps no copy of either. It drives the
// same face through the Node entry, against the harness's two targets:
//
//  - the `peer`, on a public address the guard passes, which counts the TCP connections it
//    accepts, so a refusal before the dial is observable as zero connections. A row that
//    expects a connection ("reached"), or a refusal of the scheme, runs against it;
//  - the `blocked` target, a loopback listener the guard refuses, for a row whose outcome
//    is a refusal of the address. The fixture fails the test if a connection arrives.
//
// A row whose `allow_insecure` column is set asks the oracle for the ALLOW_INSECURE switch on a
// face with a guarded default, so that its plain-http target reaches the address check. No test
// may depend on that switch (AGENTS.md, "SDK code"), so such a row runs without it, and this
// port's expected-failure file records the outcome it gives: the guard refuses the scheme before
// the address ("refused_scheme"). The replay asserts that outcome, so the entry fails when the
// row starts passing and when the face fails differently. The row's own host is dialled when it
// names one ("10.0.0.5:9", "169.254.169.254:9"); no listener is there, and the scheme is refused
// before any dial. The one face with a plain default, the key resolver, reads no switch and
// meets all its rows.
//
// A refusal is classified by the oracle's own rule (classifyRefusal), so a face refused
// for another reason does not pass. Nothing in the SDK is mocked: the transport under test
// is the face's own default, except in the control row, which injects the transport of
// `ownClient`, a client a user supplies.
//
// The rule the rows pin is that a resolver's default follows its URL's provenance: a
// fixed, operator-chosen address takes the plain transport, a host another party named
// takes the guarded one. Changing a row obliges a check of the License.uri SSRF guards
// in proto/fora/v1/fora.proto and Licensing Terms (/protocol/licensing-terms/), which say
// what a consumer must apply before it fetches a URL another party named.
import { describe } from "vitest";
import vectorsFile from "../../go/resolvers/testdata/resolver-default-vectors.json";
import type { FetchLike } from "../resolvers/fetch.ts";
import {
	createWBAKeyResolver,
	createWBAOfferDirectoryFetch,
	createWellKnownEndpointResolver,
	createWellKnownKeyResolver,
	createWellKnownRequirementsReader,
	readLicenseDocument,
	readManifest,
	readRevocationList,
	readWBADirectory,
} from "../resolvers/index.ts";
import { rejection } from "./harness/client.ts";
import { expectedOutcome, ownResultApplies, rows } from "./harness/corpus.ts";
import { expect, test } from "./harness/test.ts";

interface ResolverDefaultVector {
	name: string;
	face: string;
	target: string;
	scheme: string;
	/** The address the Go oracle dialled, empty for its loopback listener. This replay dials its own targets. */
	host: string;
	allow_insecure: boolean;
	/** "default" runs the face's own transport; "plain" injects the transport of a client the user supplies. */
	transport: string;
	outcome: string;
}

const CORPUS = vectorsFile as { license_digest: string; resolver_defaults: ResolverDefaultVector[] };
const VECTORS = CORPUS.resolver_defaults;

/** Each face's DEFAULT construction, as a caller injecting nothing; `base` is scheme://host. */
const FACES: Record<string, (scheme: string, host: string, base: string) => Promise<unknown>> = {
	wellknown_key_resolver: (_s, _h, base) =>
		createWellKnownKeyResolver(`${base}/.well-known/fora.json`).resolve("ex.v1"),
	wellknown_endpoint_resolver: (scheme, host) => createWellKnownEndpointResolver({ scheme }).resolveEndpoint(host),
	registration_requirements_reader: (scheme, host) =>
		createWellKnownRequirementsReader({ scheme }).resolveRegistrationRequirements(host),
	manifest_reader: (scheme, host) => readManifest(host, { scheme }),
	wba_directory_reader: (scheme, host) => readWBADirectory(host, { scheme }),
	revocation_list_reader: (_s, _h, base) => readRevocationList(`${base}/revocation`),
	license_document_reader: (_s, _h, base) =>
		readLicenseDocument({ uri: `${base}/license`, uri_digest: CORPUS.license_digest }),
	wba_key_resolver: (_s, _h, base) => createWBAKeyResolver().resolve("ex.v1", base),
	offer_directory_fetch: (scheme, host) => createWBAOfferDirectoryFetch({ scheme })(host),
};

/** Run one face against `scheme://host` as a caller would: with its own default transport,
 * or with `fetch` injected. Only the offer-directory fetch has a control row. */
function exercise(face: string, scheme: string, host: string, fetch: FetchLike | undefined): Promise<unknown> {
	if (fetch === undefined) {
		const run = FACES[face];
		if (run === undefined) throw new Error(`unknown face ${face}`);
		return run(scheme, host, `${scheme}://${host}`);
	}
	if (face !== "offer_directory_fetch") throw new Error(`${face} takes no injected transport in this replay`);
	return createWBAOfferDirectoryFetch({ scheme, fetch })(host);
}

/** The faces whose default transport is the plain one: a fixed, operator-chosen URL, so no
 * guard, and no switch read. */
const PLAIN_FACES: ReadonlySet<string> = new Set(["wellknown_key_resolver"]);

/** Whether the oracle ran the row under the ALLOW_INSECURE switch: its column is set on a face
 * whose default is guarded. */
const needsSwitch = (v: ResolverDefaultVector): boolean => v.allow_insecure && !PLAIN_FACES.has(v.face);

/** Whether the row's target is this run's loopback address: a guarded default is sent to the
 * `blocked` target, which it must refuse before a connection. */
const dialsBlocked = (v: ResolverDefaultVector): boolean =>
	!PLAIN_FACES.has(v.face) &&
	v.transport === "default" &&
	v.host === "" &&
	["loopback", "loopback_https"].includes(v.target);

/** Which check refused, by the Go oracle's classifyRefusal rule applied to the rejection's
 * message and the messages of its cause chain, as Go applies it to a wrapped error. */
function classify(err: unknown): string {
	if (err === undefined) return "no error";
	const messages: string[] = [];
	for (let cur: unknown = err; cur !== undefined && cur !== null; cur = (cur as { cause?: unknown }).cause) {
		messages.push(cur instanceof Error ? cur.message : String(cur));
	}
	const text = messages.join(": ");
	if (text.includes("disallowed scheme") && text.includes("SSRF guard")) return "refused_scheme";
	if (text.includes("refusing to dial") && text.includes("SSRF guard")) return "refused_address";
	return `other: ${text}`;
}

/** The outcome of a row against a target that counts connections: "reached" when one arrived,
 * else the refusal. A face that contains its failures resolves with "no directory", and with
 * no connection made that is all its seam reports: "not_reached". */
function outcomeAt(connections: number, err: unknown): string {
	if (connections > 0) return "reached";
	return err === undefined ? "not_reached" : classify(err);
}

describe("resolver default transports match the Go oracle", () => {
	test("replays a non-empty corpus", () => {
		expect(VECTORS.length).toBeGreaterThan(0);
	});

	for (const { pointer, row: v } of rows<ResolverDefaultVector>("resolver-default")) {
		test(pointer, async ({ peer, blocked, ownClient }) => {
			expect(
				needsSwitch(v),
				`${pointer}: a row that needs the switch is listed as an expected failure, and only such a row is`,
			).toBe(!ownResultApplies(pointer));
			const target = dialsBlocked(v) ? blocked : peer;
			const host = v.host === "" ? target.host : v.host;
			const fetch = v.transport === "plain" ? ownClient(peer).fetch : undefined;
			const err = await rejection(exercise(v.face, v.scheme, host, fetch));
			const got = outcomeAt(v.host === "" ? target.connections : 0, err);
			const want = expectedOutcome(pointer, v.outcome);

			expect(
				got,
				`${pointer}: this SDK's default transport gave ${got}, expected ${want} (the Go oracle ${v.outcome}). ` +
					"If the change is intended, change the oracle and check it against the License.uri SSRF " +
					"guards in proto/fora/v1/fora.proto.",
			).toBe(want);
		});
	}
});
