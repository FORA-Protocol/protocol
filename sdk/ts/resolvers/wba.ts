// The WBA identity-directory key resolver + revocation poller. Ports
// sdk/go/helpers/wbakeyresolver.go 1:1: resolve a thumbprint (the RFC 9421 keyid,
// NEVER a kid) against a WBA directory, enforcing the key's [not_before,
// not_after) window and the host's revocation snapshot. The directory — the origin
// the signature's own covered Signature-Agent member names, which Go threads through
// ctx — is passed EXPLICITLY as the second resolve argument. A directory is fetched
// with no redirect, must be served as WBA_DIRECTORY_MEDIA_TYPE, and only the keys that
// signed its response are ever handed out. The gen Zod schemas decode the WBA docs (thumbprint-keyed,
// need no kid); thumbprint reuses the byte-parity-pinned primitive.
//
// The monotonic revocation guard + far-future as_of clamp + revocation priming
// live in the SHARED refresh routine (refreshRevocationFor), invoked by BOTH the
// sync directory-fetch path AND the Run poller — never poller-only.

import type { KeyRevocationListSchema } from "../../../gen/ts/wire/schemas.ts";
import { hostAnchored } from "../src/hosts.ts";
import type { Ed25519Verify } from "../src/pop.ts";
import { fetchRevocationList, fetchWBAFile, WBA_DIRECTORY_PATH, type WBAFile } from "./documents.ts";
import { KeyExpired, KeyRevoked, RevocationUnevaluated } from "./errors.ts";
import type { FetchLike } from "./fetch.ts";
import { keyActiveAt, keyByThumbprint, publicKeyOf } from "./wba-keys.ts";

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

const AS_OF_SKEW_MS = 300_000; // far-future as_of clamp ceiling

/** Options for the WBA resolver. Zero values are safe defaults; tests inject the
 * clock (`now`), the poll timer (`after`), and the armed/cycle seams. */
export interface WBAKeyResolverOptions {
	ttlMs?: number;
	pollIntervalMs?: number;
	/** Throttle for the unknown-thumbprint force-refresh, per directory host (≤0 →
	 * 5000). The resolver runs BEFORE the ed25519 check and the host is the
	 * caller-supplied Signature-Agent, so this caps the outbound directory GETs an
	 * unauthenticated caller can drive by presenting unknown thumbprints. The
	 * TTL-cache refresh path is NOT gated by it. */
	syncDebounceMs?: number;
	/** When set, `resolve` fails closed with RevocationUnevaluated for a key whose
	 * directory declares a revocation_url but no snapshot has been fetched
	 * (unreachable or not host-anchored) — i.e. revocation could not be evaluated.
	 * Default false keeps the best-effort behavior (a declared-but-unreachable
	 * revocation channel does not block resolution). Set it where a revoked key
	 * must never resolve even if the revocation channel is down. */
	requireRevocation?: boolean;
	now?: () => number;
	after?: (ms: number) => Promise<void>;
	onPollArmed?: () => void;
	onPollCycle?: () => void;
	/** The Ed25519 verify primitive a directory's response signatures are checked with,
	 * for a runtime without WebCrypto Ed25519 (Fastly Compute). Defaults to WebCrypto.
	 * Without a working primitive every listed key reads as unsigned and none resolves. */
	verifyEd25519?: Ed25519Verify;
	/** The transport directories and revocation lists are fetched through. Required
	 * here; the Node entry's createWBAKeyResolver defaults it to the SSRF-guarded
	 * transport, because the directory host comes from the request-supplied
	 * Signature-Agent and is fetched pre-auth. An edge runtime injects its own. */
	fetch: FetchLike;
}

/** The WBA key face. `resolve` returns the raw Ed25519 public key, `undefined`
 * for an unknown/absent thumbprint (fall-through), and throws KeyRevoked /
 * KeyExpired / DirectoryUnavailable for the distinct fail-closed verdicts. */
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

interface RevSet {
	thumbprints: Set<string>;
	asOf: number;
}

class WBAResolverImpl implements WBAKeyResolver {
	private readonly ttlMs: number;
	private readonly pollMs: number;
	private readonly syncDebounceMs: number;
	private readonly requireRevocation: boolean;
	private readonly now: () => number;
	private readonly after: (ms: number) => Promise<void>;
	private readonly onPollArmed: (() => void) | undefined;
	private readonly onPollCycle: (() => void) | undefined;
	private readonly fetchFn: FetchLike;
	private readonly verifyEd25519: Ed25519Verify | undefined;
	private readonly dirCache = new Map<string, DirEntry>();
	private readonly revSnapshots = new Map<string, RevSet>();
	// lastSync throttles the unknown-thumbprint force-refresh to one per debounce
	// window per host (anti-amplification); inflight coalesces a concurrent burst
	// of directory fetches for one host to a single in-flight GET (singleflight).
	private readonly lastSync = new Map<string, number>();
	private readonly inflight = new Map<string, Promise<WBAFile>>();

	constructor(opts: WBAKeyResolverOptions) {
		this.ttlMs = opts.ttlMs && opts.ttlMs > 0 ? opts.ttlMs : DEFAULT_TTL_MS;
		this.pollMs = opts.pollIntervalMs && opts.pollIntervalMs > 0 ? opts.pollIntervalMs : DEFAULT_POLL_MS;
		this.syncDebounceMs =
			opts.syncDebounceMs && opts.syncDebounceMs > 0 ? opts.syncDebounceMs : DEFAULT_SYNC_DEBOUNCE_MS;
		this.requireRevocation = opts.requireRevocation ?? false;
		this.now = opts.now ?? Date.now;
		this.after = opts.after ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
		this.onPollArmed = opts.onPollArmed;
		this.onPollCycle = opts.onPollCycle;
		this.fetchFn = opts.fetch;
		this.verifyEd25519 = opts.verifyEd25519;
	}

	async resolve(keyID: string, directory: string): Promise<Uint8Array | undefined> {
		if (directory === "" || keyID === "") return undefined;
		const parsed = directoryBase(directory);
		// A malformed Signature-Agent cannot name a directory: fall-through
		// (undefined), NOT a fail-closed DirectoryUnavailable halt.
		if (!parsed) return undefined;
		const { base, host } = parsed;
		let file = await this.wbaFile(base, host);
		let key = await keyByThumbprint(file, keyID);
		if (!key) {
			// The self-heal force-refresh below bypasses the TTL cache — the lever an
			// unauthenticated caller pulls once per unknown thumbprint. Gate it to one
			// fetch per debounce window per host: outside the window the thumbprint is
			// reported unknown WITHOUT a fetch (removal-vs-rotation self-heal still
			// works — the first unknown lookup in each window refetches).
			if (!this.beginSync(host)) return undefined;
			file = await this.syncRefresh(base, host);
			key = await keyByThumbprint(file, keyID);
			if (!key) return undefined; // removal is fall-through, never revocation
		}
		if (this.isRevoked(host, keyID)) throw new KeyRevoked(`keyid=${keyID}`);
		// Fail closed on unevaluated revocation: the directory advertises a
		// revocation channel but we hold no snapshot for it, so we cannot assert the
		// key is un-revoked. Only enforced when the caller opted into
		// requireRevocation — a present-but-empty snapshot (revocation evaluated,
		// nothing revoked) is DISTINCT from an absent one and passes.
		if (this.requireRevocation && file.revocation_url && !this.revocationSnapshotPresent(host)) {
			throw new RevocationUnevaluated(`keyid=${keyID} host=${host}`);
		}
		if (!keyActiveAt(key, this.now())) throw new KeyExpired(`keyid=${keyID}`);
		return publicKeyOf(key);
	}

	async run(signal: AbortSignal): Promise<void> {
		while (!signal.aborted) {
			const timer = this.after(this.jitteredInterval());
			notify(this.onPollArmed);
			await Promise.race([timer, whenAborted(signal)]);
			if (signal.aborted) return;
			await this.refreshAllRevocations();
			notify(this.onPollCycle);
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
	// caller records the promise in `inflight` (synchronously, before any await),
	// so peers awaiting the same host share it rather than each issuing a fetch.
	private syncRefresh(base: string, host: string): Promise<WBAFile> {
		const existing = this.inflight.get(host);
		if (existing) return existing;
		const pending = this.doRefresh(base, host).finally(() => {
			this.inflight.delete(host);
		});
		this.inflight.set(host, pending);
		return pending;
	}

	private async doRefresh(base: string, host: string): Promise<WBAFile> {
		const file = await this.fetchDirectory(base);
		this.dirCache.set(host, { file, exp: this.now() + this.ttlMs });
		await this.refreshRevocationFor(host, file);
		return file;
	}

	private fetchDirectory(base: string): Promise<WBAFile> {
		return fetchWBAFile(this.fetchFn, base + WBA_DIRECTORY_PATH, {
			now: this.now(),
			verifyEd25519: this.verifyEd25519,
		});
	}

	private isRevoked(host: string, thumbprintKey: string): boolean {
		return this.revSnapshots.get(host)?.thumbprints.has(thumbprintKey) ?? false;
	}

	// revocationSnapshotPresent reports whether a revocation snapshot has ever been
	// fetched for host. DISTINCT from "the snapshot is empty": an empty snapshot
	// means revocation WAS evaluated and nothing is revoked, whereas an absent
	// snapshot means revocation was never evaluated (revocation_url unreachable /
	// not host-anchored / not yet polled).
	private revocationSnapshotPresent(host: string): boolean {
		return this.revSnapshots.has(host);
	}

	revoked(keyId: string, directory: string): boolean {
		if (keyId === "" || directory === "") return false;
		// directoryBase keys every snapshot by the WHATWG host, which folds letter case
		// and a default port, so one directory spelled two ways reaches one list.
		const host = directoryBase(directory)?.host;
		return host !== undefined && this.isRevoked(host, keyId);
	}

	// Best-effort: a missing/cross-host/failed/undecodable revocation_url leaves the
	// prior snapshot in place. The monotonic guard + as_of clamp live here so BOTH
	// the sync path and the poller apply them identically.
	private async refreshRevocationFor(host: string, file: WBAFile): Promise<void> {
		const revURL = file.revocation_url;
		if (!revURL || !wbaHostAnchored(host, revURL)) return;
		let list: ReturnType<typeof KeyRevocationListSchema.parse>;
		try {
			list = await fetchRevocationList(this.fetchFn, revURL);
		} catch {
			return; // best-effort: a blip or an undecodable list keeps the prior snapshot
		}
		this.applyRevocation(host, list);
	}

	private applyRevocation(host: string, list: ReturnType<typeof KeyRevocationListSchema.parse>): void {
		let asOf = list.as_of ? Date.parse(list.as_of) : 0;
		if (Number.isNaN(asOf)) asOf = 0;
		const ceiling = this.now() + AS_OF_SKEW_MS;
		if (asOf > ceiling) asOf = ceiling; // clamp a far-future baseline (first-poll integrity)
		const next: RevSet = { thumbprints: new Set(list.revoked ?? []), asOf };
		const prev = this.revSnapshots.get(host);
		// Monotonic guard: a snapshot whose as_of is not STRICTLY newer than the one
		// held is a rollback and is ignored — a revoked thumbprint is never silently
		// un-revoked. The first seed is always accepted.
		if (prev !== undefined && asOf <= prev.asOf) return;
		this.revSnapshots.set(host, next);
	}

	private async refreshAllRevocations(): Promise<void> {
		const entries = [...this.dirCache.entries()];
		for (const [host, entry] of entries) {
			await this.refreshRevocationFor(host, entry.file);
		}
	}

	private jitteredInterval(): number {
		const delta = Math.floor(this.pollMs / 10);
		if (delta <= 0) return this.pollMs;
		return this.pollMs + Math.floor(Math.random() * (2 * delta + 1)) - delta;
	}
}

function notify(hook: (() => void) | undefined): void {
	if (hook) hook();
}

function whenAborted(signal: AbortSignal): Promise<void> {
	if (signal.aborted) return Promise.resolve();
	return new Promise((resolve) => {
		signal.addEventListener("abort", () => resolve(), { once: true });
	});
}

/** Normalize a directory reference (an https origin, bare host, host:port, or full
 * URL) into a scheme://host base and its host key, or `undefined` when it names no
 * host. A bare host is prefixed with https://, and an https origin is fetched over
 * https: there is no option that fetches it any other way (Go removed
 * WBAKeyResolverOptions.Scheme for the same reason), so a test reaches a local server
 * by injecting a fetch that routes the https URL to it. */
function directoryBase(ref: string): { base: string; host: string } | undefined {
	const withScheme = ref.includes("://") ? ref : `https://${ref}`;
	let url: URL;
	try {
		url = new URL(withScheme);
	} catch {
		return undefined;
	}
	if (url.host === "") return undefined;
	return { base: `${url.protocol}//${url.host}`, host: url.host };
}

/** Whether `candidate` is anchored to `anchor` — the same host and port, or a
 * subdomain of that host on that port. An SSRF guard: a cross-host
 * revocation_url is skipped, and the key stays valid.
 *
 * The predicate itself is the shared hostAnchored, which is the ONE place the
 * rule is written; this wrapper exists for the two things that are local to WBA.
 * It answers a bool rather than throwing, because a directory that names an
 * unparseable revocation_url is simply not anchored and its caller logs a skip.
 * And it requires an ABSOLUTE reference: the shared predicate reads a schemeless
 * value as https, which is right for an exchange domain and wrong here, where the
 * value is a URL a directory published rather than a domain it named.
 *
 * This used to be a private near-namesake that compared `URL.host`. It agreed on
 * ordinary hosts and diverged on the ones that matter: a default port folded away
 * at parse time cannot borrow a scheme from the other side, so an anchor of
 * "a.example:80" and a candidate of "http://a.example:80" reached two different
 * answers, and a directory that spelled its port out stopped anchoring its own
 * revocation URL. A skipped revocation poll leaves a revoked key resolving. */
function wbaHostAnchored(anchor: string, candidate: string): boolean {
	if (!candidate.includes("://")) return false;
	try {
		return hostAnchored(anchor, candidate);
	} catch {
		return false;
	}
}
