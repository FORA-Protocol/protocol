// The fixture agent's keys, for every suite that signs as an agent or proves possession of
// its key.

/** A fresh Ed25519 agent key pair. */
export async function agentKeys(): Promise<CryptoKeyPair> {
	return (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
}

/** A fresh Ed25519 agent key pair and the raw bytes of its public half. */
export async function agentKeysWithRaw(): Promise<{ keys: CryptoKeyPair; pub: Uint8Array<ArrayBuffer> }> {
	const keys = await agentKeys();
	const pub = new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey)) as Uint8Array<ArrayBuffer>;
	return { keys, pub };
}
