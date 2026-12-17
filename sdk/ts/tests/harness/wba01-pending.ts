// The Web Bot Auth -01 rows the TypeScript SDK does not meet yet: one list, read by every
// replay.
//
// The Go oracle reads and writes draft-ietf-webbotauth-httpsig-protocol-01 (WG-01)
// Signature-Agent values. Every signer writes the well-known key directory URL, a bare
// origin completed to it, and the verifier ignores a member that carries parameters and
// refuses any URL but the well-known one. The TypeScript SDK does the same, and the list
// holds no entry.
//
// Each entry names a corpus row and the face a test exercises on it,
// "<corpus>#<row>:<face>": "sign" signs the row's inputs and compares the bytes, "verify"
// verifies the row. It records the WG-01 rule the row needs and the outcome the SDK
// produces on that face today.
//
// A test over a listed row MUST fail (it.fails), and for one reason only. The test hands
// the SDK's outcome to `observe` before it asserts the oracle row. An outcome other than
// the recorded one, a test that never reports its outcome, a failure that is not an
// assertion, and a test that passes all fail the suite. An entry therefore fails when its
// row starts to pass and when the SDK starts to fail it differently. The port deletes each
// entry in the change that makes its row pass, so this list shrinks to nothing.
//
// Every key a test registers is recorded. vitest runs each file in its own module graph,
// so each (corpus, face) pair in the list is owned by one test file, which declares it
// with wba01Owns; that file checks every pending entry of the pair was registered there,
// and wba-signature-agent.parity.test.ts checks every pair is owned exactly once.

import type { Agent } from "./agent.ts";
import type { NewClock } from "./clocks.ts";
import { expect, type Keys, test } from "./test.ts";

/** One pending row: the WG-01 rule it needs, and the SDK's outcome on it today. Where the
 * tests over a row exercise different faces, `today` maps each test's name to its
 * outcome. */
export type Pending = { rule: string; today: string | Readonly<Record<string, string>> };

/** A pending row's outcome is not the one the list records. */
export class PendingOutcomeChangedError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "PendingOutcomeChangedError";
	}
}

/** A verify face's outcome: "valid", or the refusal reason and its Accept-Signature. */
export function verifyOutcome(valid: boolean, reason?: string, acceptSignature?: string): string {
	if (valid) return "valid";
	return acceptSignature ? `refused ${reason}; Accept-Signature: ${acceptSignature}` : `refused ${reason}`;
}

/** A sign face's outcome: the Signature-Agent the SDK writes. */
export function signOutcome(signatureAgent: string | null | undefined): string {
	return `writes Signature-Agent: ${signatureAgent}`;
}

/** The outcome of a face that threw instead of answering. */
export function raisedOutcome(err: unknown): string {
	if (err instanceof Error && "reason" in err) return `throws ${err.name} (${String(err.reason)})`;
	return `throws ${err instanceof Error ? err.name : String(err)}`;
}

export const PENDING_WBA_01: Record<string, Pending> = {};

/** Every key a test in this file registered, pending or not. */
const registered = new Set<string>();

// isAssertion tells an assertion failure from any other error: a failed `expect`, or a failed
// custom matcher such as toBeRefused, which vitest reports as an Error carrying `actual` and `expected`.
function isAssertion(err: unknown): boolean {
	return err instanceof Error && (err.name === "AssertionError" || ("actual" in err && "expected" in err));
}

/** What a test over a row reports the SDK's outcome to. */
export type Observe = (outcome: string) => void;
/** The fixtures a test over a row can take: the ones that send nothing. */
export type RowFixtures = { keys: Keys; agent: Agent; clock: NewClock };
type TestBody = (observe: Observe, fixtures: RowFixtures) => unknown;

const ignore: Observe = () => undefined;

/** wba01It returns the registration for a test over one corpus row: the harness's `test`, or,
 * when the row is pending for this face, a test that must fail on an assertion after
 * reporting the recorded outcome. Anything else returns normally, which test.fails reports
 * as a failure, with the reason written to stderr. */
export function wba01It(corpus: string, row: string, face: "sign" | "verify"): (name: string, fn: TestBody) => void {
	const key = `${corpus}#${row}:${face}`;
	registered.add(key);
	const entry = PENDING_WBA_01[key];
	if (entry === undefined)
		return (name, fn) => test(name, async ({ keys, agent, clock }) => void (await fn(ignore, { keys, agent, clock })));
	return (name, fn) =>
		test.fails(`${name} (pending -01: ${entry.rule})`, async ({ keys, agent, clock }) => {
			const recorded = typeof entry.today === "string" ? entry.today : entry.today[name];
			let observed = false;
			const observe: Observe = (outcome) => {
				observed = true;
				if (outcome !== recorded) {
					throw new PendingOutcomeChangedError(
						`${key} [${name}]: the SDK's outcome is now ${JSON.stringify(outcome)}, the pending list records ${JSON.stringify(recorded)}. Delete the entry if the row passes, or record the new outcome.`,
					);
				}
			};
			try {
				await fn(observe, { keys, agent, clock });
			} catch (err) {
				if (isAssertion(err) && observed) throw err;
				console.error(
					observed ? String(err) : `${key} [${name}]: the test never reported its outcome (${String(err)})`,
				);
				return;
			}
			console.error(`${key} [${name}]: the row passes; delete its pending entry`);
		});
}

/** wba01Owns declares that this file registers every pending entry of one (corpus, face)
 * pair, and registers the test that checks it after the file's tests are collected. */
export function wba01Owns(corpus: string, face: "sign" | "verify"): void {
	test(`every pending ${corpus} ${face} entry is registered by a test in this file`, () => {
		const prefix = `${corpus}#`;
		const suffix = `:${face}`;
		const missing = Object.keys(PENDING_WBA_01).filter(
			(k) => k.startsWith(prefix) && k.endsWith(suffix) && !registered.has(k),
		);
		expect(missing).toEqual([]);
	});
}
