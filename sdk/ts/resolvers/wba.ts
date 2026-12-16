// The WBA identity-directory key resolver + revocation poller. Ports
// sdk/go/helpers/wbakeyresolver.go 1:1: resolve a thumbprint (the RFC 9421 keyid,
// NEVER a kid) against a WBA directory, enforcing the key's [not_before,
// not_after) window and the host's revocation snapshot. The directory — the origin
// the signature's own covered Signature-Agent member names, which Go threads through
// ctx — is passed EXPLICITLY as the second resolve argument. A directory is fetched
// with no redirect and must be served as WBA_DIRECTORY_MEDIA_TYPE; its response
// signature, present or not, is not read, so every key it lists is used. The gen Zod
// schemas decode the WBA docs (thumbprint-keyed, need no kid); thumbprint reuses the
// byte-parity-pinned primitive.
//
// The monotonic revocation guard + far-future as_of clamp + revocation priming
// live in the SHARED refresh routine (refreshRevocationFor), invoked by BOTH the
// sync directory-fetch path AND the Run poller — never poller-only.

import { refusalReason } from "../src/refusal.ts";
import { positiveOr } from "./cache-ttl.ts";
import { directoryBase, parseDirectoryRef } from "./directory-ref.ts";
import { fetchWBAFile, WBA_DIRECTORY_PATH, type WBAFile } from "./documents.ts";
import { DirectoryUnavailable, KeyExpired, KeyRevoked } from "./errors.ts";
import type { FetchLike } from "./fetch.ts";
import { SingleFlight } from "./single-flight.ts";
import { keyActiveAt, keyByThumbprint, publicKeyOf } from "./wba-keys.ts";
import { RevocationBook } from "./wba-revocation.ts";

// Re-exported so the module that has always carried them still does; the one copy of
// each lives with the document reads in ./documents.ts.
export { WBA_DIRECTORY_PATH, wbaDirectoryURL } from "./documents.ts";
export {
	activeEd25519Key,
	activeEd25519KeyScreened,
	activeEd25519KeyWithExpiry,
	activeEd25519KeyWithExpiryScreened,
} from "./wba-keys.ts";

const DEFAULT_TTL_MS = 3_600_000; // 1 hour

const DEFAULT_POLL_MS = 300_000; // 300 s

const DEFAULT_SYNC_DEBOUNCE_MS = 5_000; // unknown-thumbprint force-refresh throttle

/** Options for the WBA resolver. Zero values are safe defaults; tests inject the
 * clock (`now`) and the poll timer (`after`). */
export interface WBAKeyResolverOptions {
	ttlMs?: number;
	pollIntervalMs?: number;
	/** Throttle for the unknown-thumbprint force-refresh, per directory host (≤0 →
	 * 5000). The resolver runs BEFORE the ed25519 check and the host is the
	 * caller-supplied Signature-Agent, so this caps the outbound directory GETs an
	 * unauthenticated caller can drive by presenting unknown thumbprints. The
	 * TTL-cache refresh path is NOT gated by it. */
	syncDebounceMs?: number;
	now?: () => number;
	after?: (ms: number) => Promise<void>;
	/** The transport directories and revocation lists are fetched through. Required
	 * here; the Node entry's createWBAKeyResolver defaults it to the SSRF-guarded
	 * transport, because the directory host comes from the request-supplied
	 * Signature-Agent and is fetched pre-auth. An edge runtime injects its own, used as
	 * given: a directory is still read over https with no redirect, and a revocation list
	 * over https on every hop. */
	fetch: FetchLike;
}

/** The WBA key face. `resolve` returns the raw Ed25519 public key, `undefined`
 * for an unknown/absent thumbprint (fall-through), and throws KeyRevoked /
 * KeyExpired / RevocationUnevaluated / DirectoryUnavailable for the distinct fail-closed
 * verdicts. A directory whose revocation_url is on its own host is screened against that
 * list on every read, with no option to skip it. */
export interface WBAKeyResolver {
	resolve(thumbprint: string, directory: string): Promise<Uint8Array | undefined>;
	run(signal: AbortSignal): Promise<void>;
	/** Whether `keyId` (a thumbprint) is on the revocation list of the key directory
	 * `directory` names, and on no other list. A list covers only its own directory's
	 * keys: no party's list revokes another party's key, even when it names that key's
	 * thumbprint. `directory` is a directory reference as `resolve` takes it (an https
	 * origin or a bare host), normalized the same way, so letter case and a port of 443
	 * written out name the same directory. An empty or unusable reference, or an empty
	 * `keyId`, answers false.
	 *
	 * The answer is membership, INDEPENDENT of WBA directory membership: `resolve`
	 * gates a key only when the directory lists it (removal is not revocation), so a
	 * key resolved from another source — e.g. a static bootstrap file holding a copy of
	 * that party's key — is invisible to that path, and `revoked` is the fail-closed
	 * hook a composite consults against the key owner's own list. A directory's list is
	 * known once the directory has been fetched, including a directory that lists no
	 * key; before that it answers false (membership only, never an outage). */
	revoked(keyId: string, directory: string): boolean;
}

/** Construct a WBA resolver with defaults applied (every option but `fetch`). */
export function createWBAKeyResolver(opts: WBAKeyResolverOptions): WBAKeyResolver {
	return new WBAResolverImpl(opts);
}

interface DirEntry {
	file: WBAFile;
	exp: number;
}

class WBAResolverImpl implements WBAKeyResolver {
	private readonly ttlMs: number;
	private readonly pollMs: number;
	private readonly syncDebounceMs: number;
	private readonly now: () => number;
	private readonly after: (ms: number) => Promise<void>;
	private readonly fetchFn: FetchLike;
	private readonly book: RevocationBook;
	private readonly dirCache = new Map<string, DirEntry>();
	// The https origin each cached directory was read from, for the poller's re-read.
	private readonly dirBase = new Map<string, string>();
	// lastSync throttles the unknown-thumbprint force-refresh to one per debounce
	// window per host (anti-amplification); inflight coalesces a concurrent burst
	// of directory fetches for one host to a single in-flight GET (singleflight).
	private readonly lastSync = new Map<string, number>();
	private readonly inflight = new SingleFlight<string, WBAFile>();

	constructor(opts: WBAKeyResolverOptions) {
		this.ttlMs = positiveOr(opts.ttlMs, DEFAULT_TTL_MS);
		this.pollMs = positiveOr(opts.pollIntervalMs, DEFAULT_POLL_MS);
		this.syncDebounceMs = positiveOr(opts.syncDebounceMs, DEFAULT_SYNC_DEBOUNCE_MS);
		this.now = opts.now ?? Date.now;
		this.after = opts.after ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
		this.fetchFn = opts.fetch;
		this.book = new RevocationBook(opts.fetch, this.now);
	}

	async resolve(keyID: string, directory: string): Promise<Uint8Array | undefined> {
		if (directory === "" || keyID === "") return undefined;
		const read = parseDirectoryRef(directory);
		if (!read.ok) {
			// A directory is fetched over https alone: a reference of another scheme is refused
			// for that, with the token, before anything is dialled.
			if (refusalReason(read.refusal) === "scheme_refused") {
				throw new DirectoryUnavailable("a key directory is fetched over https only", { cause: read.refusal });
			}
			// A malformed Signature-Agent cannot name a directory: fall-through
			// (undefined), NOT a fail-closed DirectoryUnavailable halt.
			return undefined;
		}
		const { base, host } = read.ref;
		let file = await this.wbaFile(base, host);
		let key = await keyByThumbprint(file, keyID);
		if (!key) {
			// The self-heal force-refresh below bypasses the TTL cache — the lever an
			// unauthenticated caller pulls once per unknown thumbprint. Gate it to one
			// fetch per debounce window per host: inside the window a lookup starts no
			// fetch. It waits for a read of the host's directory that is running, and is
			// judged by what that read returns, never by the copy it holds; with no read
			// running, the thumbprint is unknown (removal-vs-rotation self-heal still
			// works — the first unknown lookup in each window refetches).
			const refetch = this.beginSync(host) ? this.syncRefresh(base, host) : this.inflight.join(host);
			if (!refetch) return undefined;
			file = await refetch;
			key = await keyByThumbprint(file, keyID);
			if (!key) return undefined; // removal is fall-through, never revocation
		}
		if (this.book.isRevoked(host, keyID)) throw new KeyRevoked(`keyid=${keyID}`);
		// Fail closed on unevaluated revocation: the directory advertises a revocation
		// channel on its own host but we hold no snapshot for it, so we cannot assert the
		// key is un-revoked. A present-but-empty snapshot (revocation evaluated, nothing
		// revoked) is DISTINCT from an absent one and passes.
		this.book.admit(base, host, file);
		if (!keyActiveAt(key, this.now())) throw new KeyExpired(`keyid=${keyID}`);
		return publicKeyOf(key);
	}

	async run(signal: AbortSignal): Promise<void> {
		while (!signal.aborted) {
			const timer = this.after(this.jitteredInterval());
			await Promise.race([timer, whenAborted(signal)]);
			if (signal.aborted) return;
			await this.refreshAllRevocations();
		}
	}

	private async wbaFile(base: string, host: string): Promise<WBAFile> {
		const entry = this.dirCache.get(host);
		if (entry && this.now() < entry.exp) return entry.file;
		return this.syncRefresh(base, host);
	}

	// beginSync reports whether an unknown-thumbprint force-refresh for host may
	// proceed now, recording the attempt when it does — at most one per debounce
	// window per host, so N unknown thumbprints for one host drive ONE fetch, not N.
	private beginSync(host: string): boolean {
		const now = this.now();
		const last = this.lastSync.get(host);
		if (last !== undefined && now - last < this.syncDebounceMs) return false;
		this.lastSync.set(host, now);
		return true;
	}

	// syncRefresh force-fetches host's directory, bypassing the TTL cache. A
	// concurrent burst for the same host coalesces to ONE in-flight GET: the first
	// caller starts it, and peers awaiting the same host share it rather than each
	// issuing a fetch (SingleFlight).
	private syncRefresh(base: string, host: string): Promise<WBAFile> {
		return this.inflight.run(host, () => this.doRefresh(base, host));
	}

	// doRefresh caches the directory only once its revocation list has been read, so a
	// caller that arrives during the list read shares this fetch. A directory whose list
	// was never read is a discovery failure: admit throws RevocationUnevaluated and the
	// directory is kept nowhere, so the next request reads it again.
	private async doRefresh(base: string, host: string): Promise<WBAFile> {
		const file = await this.fetchDirectory(base);
		await this.book.refresh(base, host, file);
		this.book.admit(base, host, file);
		this.dirCache.set(host, { file, exp: this.now() + this.ttlMs });
		this.dirBase.set(host, base);
		return file;
	}

	private fetchDirectory(base: string): Promise<WBAFile> {
		return fetchWBAFile(this.fetchFn, base + WBA_DIRECTORY_PATH);
	}

	revoked(keyId: string, directory: string): boolean {
		if (keyId === "" || directory === "") return false;
		// directoryBase keys every snapshot by the WHATWG host, which folds letter case
		// and a default port, so one directory spelled two ways reaches one list.
		const host = directoryBase(directory)?.host;
		return host !== undefined && this.book.isRevoked(host, keyId);
	}

	private async refreshAllRevocations(): Promise<void> {
		const entries = [...this.dirCache.entries()];
		for (const [host, entry] of entries) {
			await this.book.refresh(this.dirBase.get(host) ?? `https://${host}`, host, entry.file);
		}
	}

	private jitteredInterval(): number {
		const delta = Math.floor(this.pollMs / 10);
		if (delta <= 0) return this.pollMs;
		return this.pollMs + Math.floor(Math.random() * (2 * delta + 1)) - delta;
	}
}

function whenAborted(signal: AbortSignal): Promise<void> {
	if (signal.aborted) return Promise.resolve();
	return new Promise((resolve) => {
		signal.addEventListener("abort", () => resolve(), { once: true });
	});
}
