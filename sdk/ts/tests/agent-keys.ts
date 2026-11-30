// The suites' Ed25519 key pairs: the fixture agent's, for every suite that signs as an agent
// or proves possession of its key, and the same kind of pair for any other party a suite
// signs as (an Exchange's offer or signed-URL key, a directory's key). Every suite makes its
// key pairs here, so the key the fixtures use is defined once.

/** A fresh, extractable Ed25519 key pair, for a party other than the fixture agent. */
export async function signingKeys(): Promise<CryptoKeyPair> {
	return (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
}

/** A fresh Ed25519 agent key pair. */
export const agentKeys: () => Promise<CryptoKeyPair> = signingKeys;

/** A fresh Ed25519 agent key pair and the raw bytes of its public half. */
export async function agentKeysWithRaw(): Promise<{ keys: CryptoKeyPair; pub: Uint8Array<ArrayBuffer> }> {
	const keys = await agentKeys();
	const pub = new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey)) as Uint8Array<ArrayBuffer>;
	return { keys, pub };
}
