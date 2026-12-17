// sdk/ts Web Bot Auth -01 Signature-Agent parity against the shared Go oracle.
//
// The Go SDK reads and sends draft-ietf-webbotauth-httpsig-protocol-01 (WG-01)
// Signature-Agent values; wba-signature-agent-vectors.json records, for each wire value,
// the key directory URL and identity the Go verifier reads from it or the typed refusal it
// answers with, and what a signer configured with a value sends. This suite replays every
// row through the public TypeScript faces: verifyRequestServer for the verdict, its reason,
// the typed refusal token and Accept-Signature, and createSigningTransport for the signer
// rows, whose sent request is verified again.
//
// The TypeScript reader and signers implement WG-01, as the Go oracle does. PENDING_WBA_01
// (harness/wba01-pending.ts, the one list every replay reads) would list a row they do not
// meet, with the outcome the SDK produces; it lists none, so a row that fails is a
// regression.

import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe } from "vitest";
import multisigVectors from "../../go/helpers/testdata/multisig-chain-vectors.json";
import popVectors from "../../go/helpers/testdata/pop-vectors.json";
import signRequestVectors from "../../go/helpers/testdata/sign-request-vectors.json";
import corpus from "../../go/helpers/testdata/wba-signature-agent-vectors.json";
import { createSigningTransport } from "../core/signing-transport.ts";
import { verifyRequestServer } from "../core/verify-request.ts";
import { WebBotAuthError } from "../core/wba.ts";
import { utf8Bytes } from "../src/base64url.ts";
import { hostOf } from "../src/hosts.ts";
import type { Agent } from "./harness/agent.ts";
import type { NewClock } from "./harness/clocks.ts";
import { rowRefusal } from "./harness/corpus.ts";
import { b64urlToBytes, hexToBytes } from "./harness/keys.ts";
import {
	capturingSend,
	directoryResolver,
	headersFor,
	memoryReplayStore,
	type VerifyRequestRow,
} from "./harness/requests.ts";
import { expect, test } from "./harness/test.ts";
import {
	type Observe,
	PENDING_WBA_01,
	raisedOutcome,
	signOutcome,
	verifyOutcome,
	wba01It,
	wba01Owns,
} from "./harness/wba01-pending.ts";

const CORPUS = "wba-signature-agent-vectors";

type VerifierRow = VerifyRequestRow & {
	expected_accept_signature?: string;
	expected_signature_agent?: string;
	expected_key_directory?: string;
	expected_identity?: string;
	outcome: string;
};

type SignerRow = {
	name: string;
	configured: string;
	signature_agent?: string;
	expected_key_directory?: string;
	outcome: string;
};

const doc = corpus as { draft: string; vectors: VerifierRow[]; signer: SignerRow[] };

async function replayVerifier(v: VerifierRow, observe: Observe, clock: NewClock): Promise<void> {
	const keyid = v.resolver_keyid || v.keyid;
	const pub = b64urlToBytes(v.resolver_pubkey_b64url);
	const origin = v.expected_signature_agent ?? "";
	const resolver = directoryResolver([{ directory: origin, keyid, pub }]);
	const verdict = await verifyRequestServer({
		method: v.method,
		url: v.url,
		body: hexToBytes(v.body_hex),
		headers: headersFor(v),
		resolve: resolver,
		replayStore: memoryReplayStore(),
		now: clock(v.now * 1000).unix,
	});
	observe(verifyOutcome(verdict.valid, verdict.reason, verdict.acceptSignature));
	const refusal = rowRefusal(v.outcome);
	if (refusal === "") {
		expect(verdict.valid, verdict.reason).toBe(true);
		expect(verdict.signatureAgent).toBe(origin);
		expect(resolver.calls).toEqual([[origin, keyid]]);
		expect(verdict.keyDirectory).toBe(v.expected_key_directory);
		expect(hostOf(verdict.keyDirectory ?? "")).toBe(v.expected_identity);
		return;
	}
	expect(verdict.valid).toBe(false);
	// Every refusal in this corpus is a single-signature one, which the server face
	// reports under the reason "signature"; the typed token comes from the directory rule.
	expect(verdict).toBeRefused("signature");
	expect(verdict.acceptSignature).toBe(v.expected_accept_signature);
	expect(resolver.calls).toEqual([]);
	// The typed refusal: the verdict's finer refusal is the row's token, which the corpus
	// records in the names the SDKs report, so no table maps them.
	expect(verdict.refusal).toBe(refusal);
}

const SIGNER_URL = "https://broker.example/fora.v1.BrokerService/Fetch";
const SIGNER_WINDOW: [number, number] = [1_700_000_000, 1_700_000_060];

async function replaySigner(v: SignerRow, observe: Observe, agent: Agent, clock: NewClock): Promise<void> {
	const { privKey, keyid } = agent.signer;
	const pub = agent.keys.pub;
	const { send, calls } = capturingSend();
	const transport = createSigningTransport(send, {
		privKey,
		keyid,
		signatureAgent: v.configured,
		window: () => SIGNER_WINDOW,
	});
	const body = utf8Bytes("{}");
	const refusal = rowRefusal(v.outcome);
	let thrown: unknown;
	try {
		await transport(SIGNER_URL, { method: "POST", headers: {}, body });
	} catch (err) {
		thrown = err;
	}
	const headers = calls[0]?.init.headers ?? {};
	observe(thrown === undefined ? signOutcome(headers["signature-agent"]) : raisedOutcome(thrown));
	if (refusal !== "") {
		expect(thrown).toBeInstanceOf(WebBotAuthError);
		expect(thrown).toBeRefused(refusal);
		expect(calls).toHaveLength(0);
		return;
	}
	expect(thrown).toBeUndefined();
	expect(calls).toHaveLength(1);
	expect(headers["signature-agent"]).toBe(v.signature_agent);
	// The request the transport sent verifies under the signer's key, in the directory
	// its member names: a signer that wrote the right header over another base fails here.
	const verdict = await verifyRequestServer({
		method: "POST",
		url: SIGNER_URL,
		body,
		headers: {
			"content-digest": headers["content-digest"] ?? "",
			"signature-input": headers["signature-input"] ?? "",
			signature: headers.signature ?? "",
			authorization: headers.authorization ?? "",
			"signature-agent": headers["signature-agent"] ?? "",
		},
		resolve: { resolve: (k) => (k === keyid ? pub : undefined) },
		replayStore: memoryReplayStore(),
		now: clock((SIGNER_WINDOW[0] + 10) * 1000).unix,
	});
	expect(verdict.valid, verdict.reason).toBe(true);
	expect(verdict.keyDirectory).toBe(v.expected_key_directory);
}

describe("sdk/ts Signature-Agent reader and signer against the WG-01 Go oracle", () => {
	test("the corpus pins draft -01", () => {
		expect(doc.draft).toBe("draft-ietf-webbotauth-httpsig-protocol-01");
	});

	test("every pending entry names a corpus row and a face", () => {
		const names = (vs: Array<{ name: string }>) => vs.map((v) => v.name);
		const rowsOf: Record<string, Set<string>> = {
			[CORPUS]: new Set([...doc.vectors.map((v) => `vectors/${v.name}`), ...doc.signer.map((s) => `signer/${s.name}`)]),
			"sign-request-vectors": new Set(names((signRequestVectors as { vectors: Array<{ name: string }> }).vectors)),
			"pop-vectors": new Set(names(popVectors as Array<{ name: string }>)),
			"multisig-chain-vectors": new Set(names((multisigVectors as { vectors: Array<{ name: string }> }).vectors)),
		};
		for (const entry of Object.keys(PENDING_WBA_01)) {
			const [corpusName = "", rest = ""] = entry.split("#");
			const face = rest.slice(rest.lastIndexOf(":") + 1);
			const row = rest.slice(0, rest.lastIndexOf(":"));
			expect(["sign", "verify"], entry).toContain(face);
			expect(rowsOf[corpusName]?.has(row), entry).toBe(true);
		}
	});

	// vitest runs each file in its own module graph, so the check that every entry is
	// registered runs in the file that owns its (corpus, face) pair; this one checks that
	// every pair in the list has exactly one owner. An owner names its pair with string
	// literals, which is what this check reads.
	test("every (corpus, face) pair in the pending list is owned by exactly one test file", () => {
		const dir = fileURLToPath(new URL(".", import.meta.url));
		const owners = new Map<string, string[]>();
		for (const file of readdirSync(dir).filter((f) => f.endsWith(".test.ts"))) {
			for (const m of readFileSync(`${dir}${file}`, "utf8").matchAll(/wba01Owns\("([^"]+)", "(sign|verify)"\)/g)) {
				const pair = `${m[1]}:${m[2]}`;
				owners.set(pair, [...(owners.get(pair) ?? []), file]);
			}
		}
		const pairs = new Set(Object.keys(PENDING_WBA_01).map((k) => `${k.split("#")[0]}:${k.split(":").at(-1)}`));
		for (const pair of pairs) expect(owners.get(pair) ?? [], pair).toHaveLength(1);
	});

	for (const v of doc.vectors) {
		wba01It(
			CORPUS,
			`vectors/${v.name}`,
			"verify",
		)(`vectors/${v.name}`, (observe, { clock }) => replayVerifier(v, observe, clock));
	}
	for (const s of doc.signer) {
		wba01It(
			CORPUS,
			`signer/${s.name}`,
			"sign",
		)(`signer/${s.name}`, (observe, { agent, clock }) => replaySigner(s, observe, agent, clock));
	}
	wba01Owns("wba-signature-agent-vectors", "verify");
	wba01Owns("wba-signature-agent-vectors", "sign");
});
