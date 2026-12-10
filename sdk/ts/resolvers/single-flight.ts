// One request in flight per key: a burst of callers for one key shares the call the first of them
// started. Edge-safe, and not an entry point of the package.

/**
 * SingleFlight coalesces concurrent calls. `run(key, start)` calls `start` when no call for `key`
 * is in flight, and otherwise hands back the one that is, so N callers asking for one key drive
 * one `start`. The call is recorded synchronously, before any await, so a caller that arrives
 * while it is pending always finds it; it is forgotten once it settles, whether it resolved or
 * rejected, so the next caller starts a fresh one.
 */
export class SingleFlight<K, V> {
	private readonly pending = new Map<K, Promise<V>>();

	run(key: K, start: () => Promise<V>): Promise<V> {
		const existing = this.pending.get(key);
		if (existing) return existing;
		const call = start().finally(() => {
			this.pending.delete(key);
		});
		this.pending.set(key, call);
		return call;
	}

	/** The call for `key` that is running, to wait for, or undefined when none is: it starts
	 * none. */
	join(key: K): Promise<V> | undefined {
		return this.pending.get(key);
	}
}
