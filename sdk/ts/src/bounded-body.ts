// Reading a body that arrives in chunks, under a cap. Not an entry point of the package.

import { concat } from "./concat.ts";

/**
 * readBoundedBody reads `body` whole and throws what `overCap` makes as soon as its total
 * passes `maxBytes`, rather than truncating it: a truncated body that happens to decode is
 * worse than a refusal. A body that is exactly `maxBytes` long is read.
 */
export async function readBoundedBody(
	body: AsyncIterable<Uint8Array>,
	maxBytes: number,
	overCap: () => Error,
): Promise<Uint8Array> {
	const chunks: Uint8Array[] = [];
	let total = 0;
	for await (const chunk of body) {
		total += chunk.length;
		if (total > maxBytes) throw overCap();
		chunks.push(chunk);
	}
	return concat(chunks, total);
}
