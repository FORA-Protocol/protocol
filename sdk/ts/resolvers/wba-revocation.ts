// The revocation snapshot of each key directory a resolver has read, and the one place a
// revocation_url is polled. The WBA key resolver and the offer-key cache each own one, so
// both anchor, clamp and guard a list by one rule, and a directory's list never answers
// for another directory's keys. Port of sdk/go/resolvers/wbarevocation.go.
//
// A directory whose revocation_url sits on its own host (an anchored one) names a
// channel, and a key of it is handed out only once that channel has been read: admit
// throws RevocationUnevaluated until then. A revocation_url on another host, or on
// another scheme than the directory's, names no channel (a list named anywhere else
// revokes nothing) and neither revokes nor blocks. No option relaxes this.

import type { KeyRevocationListSchema } from "../../../gen/ts/wire/schemas.ts";
import { hostAnchored } from "../src/hosts.ts";
import { fetchRevocationList, type WBAFile } from "./documents.ts";
import { RevocationUnevaluated } from "./errors.ts";
import type { FetchLike } from "./fetch.ts";

const AS_OF_SKEW_MS = 300_000; // far-future as_of clamp ceiling

type RevocationList = ReturnType<typeof KeyRevocationListSchema.parse>;

interface RevSet {
	thumbprints: Set<string>;
	/** The list's as_of in epoch ms, clamped; undefined when the list carries none. */
	asOf: number | undefined;
}

export class RevocationBook {
	private readonly sets = new Map<string, RevSet>();

	/** `limit` bounds the number of directories held; 0 holds every one. */
	constructor(
		private readonly fetchFn: FetchLike,
		private readonly now: () => number,
		private readonly limit = 0,
	) {}

	/** Whether `thumbprint` is on the list the directory of `host` published. */
	isRevoked(host: string, thumbprint: string): boolean {
		return this.sets.get(host)?.thumbprints.has(thumbprint) ?? false;
	}

	/** Whether the directory `file` (read from `base`, for `host`) declares a channel whose
	 * list was never read. An empty list is a snapshot: it says nothing is revoked. */
	unevaluated(base: string, host: string, file: WBAFile): boolean {
		const revURL = file.revocation_url;
		if (!revURL || !anchored(base, host, revURL)) return false;
		return !this.sets.has(host);
	}

	/** Throws RevocationUnevaluated for a directory with an anchored list that was never read. */
	admit(base: string, host: string, file: WBAFile): void {
		if (this.unevaluated(base, host, file)) {
			throw new RevocationUnevaluated(`host=${host}`);
		}
	}

	/** Replaces host's snapshot from the directory's revocation_url. Best-effort: a list
	 * that cannot be read leaves the snapshot held, and one never read leaves none, which
	 * admit refuses. */
	async refresh(base: string, host: string, file: WBAFile): Promise<void> {
		const revURL = file.revocation_url;
		if (!revURL || !anchored(base, host, revURL)) return;
		let list: RevocationList;
		try {
			list = await fetchRevocationList(this.fetchFn, revURL);
		} catch {
			return; // a blip or an undecodable list keeps the prior snapshot
		}
		this.apply(host, list);
	}

	/** Keeps `list` as host's snapshot unless it is a rollback.
	 *
	 * Monotonic guard: when both the list held and the list just read carry as_of, the new
	 * one replaces the held one only when its as_of is strictly later; one that is not is a
	 * rollback and is ignored, so a revoked thumbprint is never silently un-revoked. as_of is
	 * optional in KeyRevocationList, and a list without one is never older than the list
	 * held, so it replaces it, as does any list that follows a list without one. A host's
	 * first list is always stored. Port of the Go oracle's revocationBook.store. */
	private apply(host: string, list: RevocationList): void {
		let asOf = list.as_of ? Date.parse(list.as_of) : undefined;
		const ceiling = this.now() + AS_OF_SKEW_MS;
		if (asOf !== undefined && asOf > ceiling) asOf = ceiling; // clamp a far-future baseline (first-poll integrity)
		const prev = this.sets.get(host);
		if (prev?.asOf !== undefined && asOf !== undefined && asOf <= prev.asOf) return;
		this.makeRoom(host);
		this.sets.set(host, { thumbprints: new Set(list.revoked ?? []), asOf });
	}

	// Drops one other directory when host would exceed the limit. A dropped directory is read
	// again before one of its keys is used, so nothing is admitted unscreened.
	private makeRoom(host: string): void {
		if (this.sets.has(host) || this.limit === 0 || this.sets.size < this.limit) return;
		const other = this.sets.keys().next();
		if (!other.done) this.sets.delete(other.value);
	}
}

/** Whether `candidate` is an https-anchored revocation_url of the directory read from
 * `base` for `host`: on the directory's host, or a subdomain of it on its port, under the
 * directory's own scheme. A directory cannot downgrade its own revocation channel: a
 * plaintext url on its own host is no channel, so it is never polled in the clear. */
function anchored(base: string, host: string, candidate: string): boolean {
	if (!hostAnchoredAbsolute(host, candidate)) return false;
	try {
		return new URL(base).protocol === new URL(candidate).protocol;
	} catch {
		return false;
	}
}

/** The shared hostAnchored, answering a bool, and requiring an ABSOLUTE reference: the shared
 * predicate reads a schemeless value as https, which is right for an exchange domain and wrong
 * here, where the value is a URL a directory published rather than a domain it named. */
function hostAnchoredAbsolute(anchor: string, candidate: string): boolean {
	if (!candidate.includes("://")) return false;
	try {
		return hostAnchored(anchor, candidate);
	} catch {
		return false;
	}
}
