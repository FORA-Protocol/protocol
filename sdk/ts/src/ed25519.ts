// The one Ed25519 verification every public verifier of this SDK calls.
//
// It is an internal function over raw bytes, `verifyEd25519(publicKey, signature, message)`,
// with the 32-byte public key as a Uint8Array, never a CryptoKey. No public type, option or
// parameter names it, so a caller cannot replace it: a function that returned true would turn
// every signature check off.
//
// It runs on `crypto.subtle` when the runtime supports Ed25519 there. A runtime that does not
// (Fastly Compute) gets the verifier bundled with this package, @noble/curves' ed25519.verify
// with zip215 off (RFC 8032 strict). Which one runs is decided once per process by a probe that
// takes no input from the caller: it imports a fixed public key with
// crypto.subtle.importKey("raw", ..., "Ed25519"). Only a NotSupportedError selects the bundled
// verifier; any other failure of the probe refuses every signature. The probe reads no option,
// no environment variable and no global other than `crypto.subtle`.
//
// See docs/design-history.md, "The SDKs offer no way to relax a check".

import { ed25519 } from "@noble/curves/ed25519.js";

type Backend = (
	publicKey: Uint8Array<ArrayBuffer>,
	signature: Uint8Array<ArrayBuffer>,
	message: Uint8Array<ArrayBuffer>,
) => Promise<boolean>;

/** The public key of the first test vector of RFC 8032 section 7.1: a valid Ed25519 key the probe imports. */
const PROBE_KEY = Uint8Array.from([
	0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72,
	0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
]);

const subtle: Backend = async (publicKey, signature, message) => {
	try {
		const key = await crypto.subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"]);
		return await crypto.subtle.verify("Ed25519", key, signature, message);
	} catch {
		return false;
	}
};

const bundled: Backend = async (publicKey, signature, message) => {
	try {
		return ed25519.verify(signature, message, publicKey, { zip215: false });
	} catch {
		return false;
	}
};

const refuseAll: Backend = async () => false;

function isNotSupported(error: unknown): boolean {
	return typeof error === "object" && error !== null && (error as { name?: unknown }).name === "NotSupportedError";
}

async function probe(): Promise<Backend> {
	try {
		await crypto.subtle.importKey("raw", PROBE_KEY, { name: "Ed25519" }, false, ["verify"]);
		return subtle;
	} catch (error) {
		return isNotSupported(error) ? bundled : refuseAll;
	}
}

let chosen: Promise<Backend> | undefined;

/**
 * Whether `signature` is a valid Ed25519 signature of `message` under the 32-byte `publicKey`.
 * A key or signature of the wrong shape, and any failure of the backend, is false.
 */
export async function verifyEd25519(
	publicKey: Uint8Array<ArrayBuffer>,
	signature: Uint8Array<ArrayBuffer>,
	message: Uint8Array<ArrayBuffer>,
): Promise<boolean> {
	chosen ??= probe();
	return (await chosen)(publicKey, signature, message);
}
