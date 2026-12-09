// A gate that holds a peer's requests for one path (Peer.hold) until the test opens it: how
// a test keeps a first request in flight while it starts others, and then lets it be
// answered.

import { setTimeout as sleep } from "node:timers/promises";

/** How long a test lets a call run while the read it must wait for is held. A call that
 * waits cannot settle within it; one that starts late finds what the read cached, so a slow
 * start never fails a test. */
export const JOIN_WINDOW_MS = 200;

/** Holds the requests a peer receives for a path until `open`. */
export class Gate {
	private arrive!: () => void;
	private release!: () => void;
	/** Resolves once the first held request has arrived. */
	readonly reached = new Promise<void>((resolve) => {
		this.arrive = resolve;
	});
	private readonly opened = new Promise<void>((resolve) => {
		this.release = resolve;
	});

	/** Lets every held request, and every later one, through. A second call does nothing. */
	open(): void {
		this.release();
	}

	/** Records a request's arrival and resolves once the gate opens. The peer calls it. */
	async pass(): Promise<void> {
		this.arrive();
		await this.opened;
	}
}

/** Whether `call` is still unsettled `ms` from now: a call that waits for a read the test
 * holds has not settled by then. */
export async function waiting(call: Promise<unknown>, ms = JOIN_WINDOW_MS): Promise<boolean> {
	const settled = call.then(
		() => true,
		() => true,
	);
	return !(await Promise.race([settled, sleep(ms).then(() => false)]));
}
