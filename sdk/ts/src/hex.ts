// Hex coding of a signature: decoding a peer's Offer.signature or acceptance signature, and
// encoding the one this SDK signs.

// Strict about what a hex digit is, and about the length. Number.parseInt accepts a sign,
// leading whitespace and a trailing tail — "-1", "+f" and " a" all produce a number — so a
// signature carrying any of them would decode to bytes rather than being refused, where
// Go's hex.DecodeString and Python's bytes.fromhex refuse it. An odd length used to
// truncate silently. The value comes from a peer, so the three languages have to agree on
// what is a signature and what is garbage.
const HEX_PAIR = /^[0-9a-fA-F]{2}$/;

/** hexToBytes decodes hex to bytes, or returns undefined for anything that is not hex. */
export function hexToBytes(hex: string): Uint8Array<ArrayBuffer> | undefined {
	if (hex.length % 2 !== 0) return undefined;
	const out = new Uint8Array(hex.length / 2);
	for (let i = 0; i < out.length; i += 1) {
		const pair = hex.slice(i * 2, i * 2 + 2);
		if (!HEX_PAIR.test(pair)) return undefined;
		out[i] = Number.parseInt(pair, 16);
	}
	return out;
}

/** bytesToHex renders bytes as lowercase hexadecimal, two digits to a byte: the form of an
 * Offer.signature, an acceptance signature and a uri_digest. */
export function bytesToHex(bytes: Uint8Array): string {
	let hex = "";
	for (const b of bytes) hex += b.toString(16).padStart(2, "0");
	return hex;
}
