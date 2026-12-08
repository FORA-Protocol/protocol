// What a peer sends back (ADR-005 section 4): a status, header fields and a body that is always
// bytes. The named constructors decide the encoding, so no code infers it.

import { utf8Bytes } from "@fora-protocol/sdk-l1/base64url";
import { ContentTypeJSON } from "../../src/wire.ts";

/** Header fields as a list of name and value pairs, or as a record whose array value is one
 * field line per value. A name may repeat; names compare case-blind. */
export type HeaderFields =
	| Readonly<Record<string, string | readonly string[]>>
	| readonly (readonly [string, string])[];

/** The pairs `fields` stands for. */
function pairsOf(fields: HeaderFields): (readonly [string, string])[] {
	if (Array.isArray(fields)) return [...(fields as readonly (readonly [string, string])[])];
	return Object.entries(fields as Record<string, string | readonly string[]>).flatMap(([name, value]) =>
		(typeof value === "string" ? [value] : value).map((v): readonly [string, string] => [name, v]),
	);
}

/** How a peer carries an answer out. */
export type AnswerMode = "send" | "stall" | "reset";

/** What a peer sends back to one request. */
export class Answer {
	private constructor(
		readonly status: number,
		readonly headers: readonly (readonly [string, string])[],
		readonly body: Uint8Array<ArrayBuffer>,
		readonly mode: AnswerMode,
	) {}

	/** `value` as JSON, under the SDK's JSON content type unless `headers` name one. */
	static json(value: unknown, status = 200, headers: HeaderFields = []): Answer {
		const pairs = pairsOf(headers);
		const typed = pairs.some(([name]) => name.toLowerCase() === "content-type");
		const fields = typed ? pairs : [["content-type", ContentTypeJSON] as const, ...pairs];
		return new Answer(status, fields, utf8Bytes(JSON.stringify(value)), "send");
	}

	/** The 401 envelope an Exchange answers a request that did not verify with: `reason`, or
	 * "signature" when it names none, as its message, and `members` beside it. */
	static unauthenticated(reason?: string, members: Record<string, unknown> = {}): Answer {
		return Answer.json({ code: "unauthenticated", message: reason || "signature", ...members }, 401);
	}

	/** `body` as it is: text is encoded as UTF-8. */
	static bytes(body: Uint8Array<ArrayBuffer> | string = new Uint8Array(0), status = 200, headers: HeaderFields = []) {
		return new Answer(status, pairsOf(headers), typeof body === "string" ? utf8Bytes(body) : body, "send");
	}

	/** A redirect to `location`. */
	static redirect(location: string, status = 302): Answer {
		return new Answer(status, [["location", location]], new Uint8Array(0), "send");
	}

	/** Sends a 200 with `headers` and `after`, then holds the connection open. */
	static stall(after: Uint8Array<ArrayBuffer> | string = new Uint8Array(0), headers: HeaderFields = []): Answer {
		return new Answer(200, pairsOf(headers), typeof after === "string" ? utf8Bytes(after) : after, "stall");
	}

	/** Closes the connection with no response. */
	static reset(): Answer {
		return new Answer(0, [], new Uint8Array(0), "reset");
	}

	/** The first value of the field `name`, or undefined. */
	header(name: string): string | undefined {
		return this.headers.find(([n]) => n.toLowerCase() === name.toLowerCase())?.[1];
	}

	/** This answer as a `Response`, for an L1 parser that takes one. An empty body is no
	 * body, as a 304 or a redirect carries. */
	response(): Response {
		const body = this.body.length === 0 ? null : this.body;
		return new Response(body, { status: this.status, headers: this.headers.map(([n, v]): [string, string] => [n, v]) });
	}
}

/** The WHATWG `Response` a server-side binding sets on its context: the type, for a test that
 * holds one without building it. */
export type WireResponse = Response;

/** `length` bytes that gzip cannot shrink and that are the same on every call: a body for a
 * test of what a reader does with an answer too large to buffer and too dense to compress.
 * They come from a fixed-seed xorshift generator, so no test reads a random source. */
export function incompressible(length: number): Uint8Array<ArrayBuffer> {
	const bytes = new Uint8Array(length);
	let state = 0x9e3779b9;
	for (let i = 0; i < length; i++) {
		state ^= state << 13;
		state ^= state >>> 17;
		state ^= state << 5;
		bytes[i] = (state >>> 0) & 0xff;
	}
	return bytes;
}
