// The document read enforces its own bounds, whatever transport is injected: a body cap,
// one deadline for the whole read, the redirect cap and the scheme of every hop. The edge
// entry hands the runtime's own fetch straight to the readers, so these are exercised
// through a fetch answering WHATWG Responses (as a Worker's does), and the body cap also
// through the guarded default against a live peer; resolvers-http-wiring.test.ts drives the
// redirect cap over a real socket. Go and Python enforce the same cap and deadline in
// their readers; the redirect rules match their guarded clients.
//
// The bounds are exercised twice: on a runtime with AbortController and AbortSignal, and on
// one without either, as Fastly Compute's JavaScript runtime is. Here both are stubbed as
// undefined rather than deleted, because Node's own Response reads the global AbortSignal
// when it first loads; edge-fastly-globals.test.ts runs the edge entry where neither exists
// at all. A refusal counts only once the read is shown to have reached its transport,
// because a read that failed before it fetched anything is a DirectoryUnavailable too.

import { beforeEach, describe } from "vitest";
import { readRevocationList } from "../resolvers/edge.ts";
import { DirectoryUnavailable, DocumentNotFound, RedirectRefused } from "../resolvers/errors.ts";
import {
	DOCUMENT_READ_TIMEOUT_MS,
	type FetchLike,
	type FetchResponse,
	fetchDocument,
	fetchSoft,
	MAX_DOC_BYTES,
} from "../resolvers/fetch.ts";
import { createGuardedFetch } from "../resolvers/http.ts";
import { MAX_REDIRECTS } from "../resolvers/ssrf.ts";
import { refusalReason } from "../src/refusal.ts";
import { Answer } from "./harness/answers.ts";
import { rejection } from "./harness/client.ts";
import {
	breakAbortController,
	emptyResponse,
	fakeTimers,
	followedResponse,
	lackAbortControl,
	lateTransport,
	okResponse as ok,
	redirectResponse as redirect,
} from "./harness/doubles.ts";
import { countdownLocation, fetchRouting } from "./harness/loopback.ts";
import { stalledBody } from "./harness/origin.ts";
import { expect, test } from "./harness/test.ts";

/** A redirect chain on https://doc.example: /n answers a relative redirect to /(n-1),
 * and /0 is the document. */
function chain(): ReturnType<typeof fetchRouting> {
	return fetchRouting((url) => {
		const location = countdownLocation(new URL(url).pathname);
		return location === undefined ? ok("{}") : redirect(location);
	});
}

/** The two runtimes a read must work on. Node, Workers and Deno have AbortController and
 * AbortSignal; Fastly Compute has neither. The one with them runs first, so Node's own
 * fetch machinery loads with them. */
const RUNTIMES = [
	{ name: "a runtime with AbortController", abort: true },
	{ name: "a runtime without AbortController, as Fastly Compute is", abort: false },
];

/** Read through `fetch` while the clock runs past the deadline, and check the read is refused
 * as unavailable, naming the deadline. */
async function refusedAtTheDeadline(timers: ReturnType<typeof fakeTimers>, fetch: FetchLike): Promise<void> {
	const outcome = rejection(fetchDocument(fetch, "https://doc.example/slow"), DirectoryUnavailable);
	await timers.advance(DOCUMENT_READ_TIMEOUT_MS);
	const err = await outcome;
	expect(err.message).toContain(`within ${DOCUMENT_READ_TIMEOUT_MS} ms`);
}

function lackAbortUnless(abort: boolean): void {
	if (!abort) lackAbortControl();
}

describe.each(RUNTIMES)("on $name: the document read bounds the body", ({ abort }) => {
	beforeEach(() => {
		lackAbortUnless(abort);
	});

	test("accepts a body of exactly MAX_DOC_BYTES and refuses one byte more", async () => {
		const exact = fetchRouting(() => ok(new Uint8Array(MAX_DOC_BYTES)));
		expect((await fetchDocument(exact.fetch, "https://doc.example/d")).body.byteLength).toBe(MAX_DOC_BYTES);

		const over = fetchRouting(() => ok(new Uint8Array(MAX_DOC_BYTES + 1)));
		await expect(fetchDocument(over.fetch, "https://doc.example/d")).rejects.toBeInstanceOf(DirectoryUnavailable);
		expect(over.calls).toHaveLength(1);
	});

	test("stops reading a body that never ends once it passes the cap", async () => {
		const chunk = new Uint8Array(64 * 1024);
		let pulls = 0;
		const endless = new ReadableStream<Uint8Array>({
			pull(controller) {
				pulls += 1;
				controller.enqueue(chunk);
			},
		});
		const { fetch } = fetchRouting(() => ok(endless));
		await expect(fetchDocument(fetch, "https://doc.example/d")).rejects.toBeInstanceOf(DirectoryUnavailable);
		// The cap is 16 chunks; the read takes the one that crosses it and stops.
		expect(pulls).toBeGreaterThan(MAX_DOC_BYTES / chunk.byteLength);
		expect(pulls).toBeLessThanOrEqual(MAX_DOC_BYTES / chunk.byteLength + 2);
	});

	test("refuses an over-cap body through an edge reader, and fetchSoft reads it as absent", async () => {
		const { fetch, calls } = fetchRouting(() => ok(new Uint8Array(MAX_DOC_BYTES + 1)));
		await expect(readRevocationList("https://doc.example/rev", { fetch })).rejects.toBeInstanceOf(DirectoryUnavailable);
		expect(await fetchSoft(fetch, "https://doc.example/rev")).toBeUndefined();
		expect(calls).toHaveLength(2);
	});
});

describe.each(RUNTIMES)("on $name: the document read follows redirects itself", ({ abort }) => {
	beforeEach(() => {
		lackAbortUnless(abort);
	});

	test(`asks the transport not to follow, and hands it ${abort ? "the read's signal" : "no signal"}`, async () => {
		const { fetch, calls } = chain();
		await fetchDocument(fetch, "https://doc.example/2");
		expect(calls).toHaveLength(3);
		for (const call of calls) {
			expect(call.init?.redirect).toBe("manual");
			if (abort) expect(call.init?.signal).toBeInstanceOf(AbortSignal);
			else expect(Object.keys(call.init ?? {})).toEqual(["redirect"]);
		}
	});

	test(`follows ${MAX_REDIRECTS} redirects, resolving a relative Location, and refuses one more`, async () => {
		const at = chain();
		const doc = await fetchDocument(at.fetch, `https://doc.example/${MAX_REDIRECTS}`);
		expect(doc.url).toBe(`https://doc.example/${MAX_REDIRECTS}`);
		expect(at.calls.map((c) => c.url).at(-1)).toBe("https://doc.example/0");

		const over = chain();
		await expect(fetchDocument(over.fetch, `https://doc.example/${MAX_REDIRECTS + 1}`)).rejects.toBeInstanceOf(
			DirectoryUnavailable,
		);
		expect(over.calls).toHaveLength(MAX_REDIRECTS + 1);
	});

	test.each([
		["a step down from https to plaintext http", "http://doc.example/next"],
		["a scheme that is not http(s)", "ftp://doc.example/next"],
		["credentials in the Location", "https://user:secret@doc.example/next"],
	])("refuses a redirect with %s", async (_name, location) => {
		const { fetch, calls } = fetchRouting((url) =>
			url === "https://doc.example/start" ? redirect(location) : ok("{}"),
		);
		// A hop a follow read will not take is an unavailable document, not a refused
		// redirect: only a key directory refuses a redirect outright.
		const err = await rejection(fetchDocument(fetch, "https://doc.example/start"), DirectoryUnavailable);
		expect(err).not.toBeInstanceOf(RedirectRefused);
		expect(calls).toHaveLength(1);
	});

	test("reads a followed redirect that ends at a 404 as a missing document", async () => {
		const moved = fetchRouting((url) => (url === "https://doc.example/start" ? redirect("/list") : ok("{}")));
		expect((await fetchDocument(moved.fetch, "https://doc.example/start")).url).toBe("https://doc.example/start");
		const gone = fetchRouting((url) => (url === "https://doc.example/start" ? redirect("/gone") : emptyResponse(404)));
		const err = await rejection(fetchDocument(gone.fetch, "https://doc.example/start"), DocumentNotFound);
		expect(err).not.toBeInstanceOf(RedirectRefused);
		expect(gone.calls).toHaveLength(2);
	});
});

describe.each(RUNTIMES)("on $name: the document read follows redirects itself (part 2)", ({ abort }) => {
	beforeEach(() => {
		lackAbortUnless(abort);
	});

	test("refuses a read that starts in plaintext, before the transport is called", async () => {
		const { fetch, calls } = fetchRouting((url) =>
			url === "http://doc.example/start" ? redirect("http://doc.example/next") : ok("{}"),
		);
		const err = await rejection(fetchDocument(fetch, "http://doc.example/start"), DirectoryUnavailable);
		expect(refusalReason(err)).toBe("scheme_refused");
		expect(calls).toHaveLength(0);
	});

	test("refuses a hop to plaintext http, whichever scheme the read started in", async () => {
		const { fetch, calls } = fetchRouting((url) =>
			url === "https://doc.example/start" ? redirect("http://doc.example/next") : ok("{}"),
		);
		const err = await rejection(fetchDocument(fetch, "https://doc.example/start"), DirectoryUnavailable);
		expect(refusalReason(err)).toBe("scheme_refused");
		expect(calls).toHaveLength(1);
	});

	test("refuses a 3xx that names no new location, and any 3xx for a key directory", async () => {
		const notModified = fetchRouting(() => emptyResponse(300));
		const plain = await rejection(fetchDocument(notModified.fetch, "https://doc.example/d"), DirectoryUnavailable);
		expect(plain).not.toBeInstanceOf(RedirectRefused);
		expect(notModified.calls).toHaveLength(1);

		const directory = fetchRouting(() => redirect("https://doc.example/elsewhere"));
		const refused = await rejection(
			fetchDocument(directory.fetch, "https://doc.example/dir", { noRedirect: true }),
			RedirectRefused,
		);
		expect(refused).toBeInstanceOf(DirectoryUnavailable);
		expect(refused.message).not.toContain("elsewhere");
		expect(directory.calls).toHaveLength(1);
	});

	test("refuses a Location no URL parser reads as malformed_url, on a key-directory read too", async () => {
		const { fetch, calls } = fetchRouting(() => redirect("http://[::1"));
		const read = fetchDocument(fetch, "https://doc.example/dir", { noRedirect: true });
		const err = await rejection(read, DirectoryUnavailable);
		expect(err).not.toBeInstanceOf(RedirectRefused);
		expect(refusalReason(err)).toBe("malformed_url");
		expect(calls).toHaveLength(1);
	});

	test("refuses a response the transport followed although it was asked not to", async () => {
		const { fetch, calls } = fetchRouting(() => followedResponse());
		const plain = await rejection(fetchDocument(fetch, "https://doc.example/d"), DirectoryUnavailable);
		expect(plain).not.toBeInstanceOf(RedirectRefused);
		await rejection(fetchDocument(fetch, "https://doc.example/dir", { noRedirect: true }), RedirectRefused);
		expect(calls).toHaveLength(2);
	});

	test("never fetches a URL that is not http(s)", async () => {
		const { fetch, calls } = fetchRouting(() => ok("{}"));
		await expect(fetchDocument(fetch, "data:application/json,{}")).rejects.toBeInstanceOf(DirectoryUnavailable);
		expect(calls).toHaveLength(0);
	});
});

describe.each(RUNTIMES)("on $name: the document read ends at its deadline", ({ abort }) => {
	beforeEach(() => {
		lackAbortUnless(abort);
	});

	test(`gives up when the transport never answers, ${abort ? "and aborts the signal it passed" : "though it could hand it no signal"}`, async () => {
		const timers = fakeTimers();
		const { fetch, calls } = fetchRouting(() => new Promise(() => undefined));
		await refusedAtTheDeadline(timers, fetch);
		expect(calls).toHaveLength(1);
		if (abort) expect(calls[0]?.init?.signal?.aborted).toBe(true);
		else expect(Object.keys(calls[0]?.init ?? {})).toEqual(["redirect"]);
	});

	test("reports its deadline even when the transport gives up as its signal aborts", async () => {
		const timers = fakeTimers();
		// A transport that honours the signal, as undici does: it fails the moment the
		// signal aborts. The read's own refusal must still be the one reported. Where there
		// is no signal to honour, it never answers.
		const { fetch, calls } = fetchRouting(
			(_url, init) =>
				new Promise((_resolve, reject) => {
					init?.signal?.addEventListener("abort", () => reject(new Error("aborted by the read")), { once: true });
				}),
		);
		await refusedAtTheDeadline(timers, fetch);
		expect(calls).toHaveLength(1);
	});

	test.each([
		["gives up on a body that stalls, and cancels it", undefined],
		["refuses a body cut off at the deadline, and never returns it short", new Uint8Array(10)],
	])("%s", async (_title, sent) => {
		const timers = fakeTimers();
		const body = stalledBody(sent);
		const { fetch, calls } = fetchRouting(() => ok(body.stream));
		await refusedAtTheDeadline(timers, fetch);
		expect(calls).toHaveLength(1);
		expect(body.cancelled()).toBe(true);
	});

	test("releases an answer that arrives after the deadline, unread", async () => {
		const timers = fakeTimers();
		const body = stalledBody();
		const { fetch, calls, answer } = lateTransport();
		await refusedAtTheDeadline(timers, fetch);
		expect(calls).toHaveLength(1);
		answer(body.stream);
		await timers.advance(0);
		expect(body.cancelled()).toBe(true);
	});
});

describe("every failure of a document read is a DirectoryUnavailable, its cause the error that ended it", () => {
	test("when the runtime's AbortController cannot be built", async () => {
		const boom = new Error("no controller");
		breakAbortController(boom);
		const { fetch, calls } = fetchRouting(() => ok("{}"));
		const err = await rejection(fetchDocument(fetch, "https://doc.example/d"), DirectoryUnavailable);
		expect(err.cause).toBe(boom);
		expect(calls).toHaveLength(0);
	});

	test("when the transport's answer throws as the read inspects it", async () => {
		const boom = new TypeError("status unreadable");
		const fetch: FetchLike = async (): Promise<FetchResponse> => ({
			get status(): number {
				throw boom;
			},
			text: async () => "",
		});
		const err = await rejection(fetchDocument(fetch, "https://doc.example/d"), DirectoryUnavailable);
		expect(err.cause).toBe(boom);
	});
});

// The redirect cap over a real socket is driven in resolvers-http-wiring.test.ts, so this
// holds the body cap alone.
describe("the Node default transport under the reader's bounds", () => {
	test("refuses an over-cap body", async ({ peer }) => {
		peer.answer(Answer.bytes(new Uint8Array(MAX_DOC_BYTES + 1), 200, { "content-type": "application/json" }));
		const transport = createGuardedFetch({ ca: peer.trust });
		await expect(fetchDocument(transport, peer.urlFor("/big"))).rejects.toBeInstanceOf(DirectoryUnavailable);
	});
});
