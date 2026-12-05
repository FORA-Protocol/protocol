// The test every file imports (ADR-005): vitest's `test` extended with the fixtures, and the
// `expect` that has `toBeRefused`. A test file takes `test` and `expect` from here, never from
// vitest, so every test can use every fixture; vitest sets one up only when a test
// destructures it. Fixture declarations live only in this file.

import { test as base, expect as baseExpect } from "vitest";

import { type Agent, agentOf } from "./agent.ts";
import { buildClient, type NewClient, type OwnClient, ownClientFor } from "./clients.ts";
import { Clock, type NewClock } from "./clocks.ts";
import type { ExchangeName } from "./exchange.ts";
import { Exchange } from "./exchange.ts";
import { type KeyPair, keyFromSeed, namedKey } from "./keys.ts";
import { Origin } from "./origin.ts";
import type { CastName } from "./peer-material.ts";
import { Blocked, Peer, type PeerOptions } from "./peers.ts";
import { toBeRefused } from "./refusals.ts";

declare module "vitest" {
	interface Assertion<T> {
		/** The refusal carries the reason token `reason` (ADR-005 `refused`). */
		toBeRefused(reason: string): T;
	}
	interface AsymmetricMatchersContaining {
		toBeRefused(reason: string): void;
	}
}

baseExpect.extend({ toBeRefused });

export const expect = baseExpect;

/** The `keys` fixture: `keys(name)` and `keys.fromSeed(hex)`. */
export type Keys = ((name: string) => Promise<KeyPair>) & { fromSeed: (hex: string) => Promise<KeyPair> };

/** The fixtures a test destructures. */
export interface Fixtures {
	/** The peer `name` of the cast, started and closed with the test. An Exchange of the cast
	 * (`exchange`, `exchange-a`, `exchange-b`) is an Exchange, signing under `keys(name)`. */
	peers: Peers;
	/** A peer at `peer.fora.test`. */
	peer: Peer;
	/** An Exchange at `exchange.fora.test` that signs under `keys("exchange")`. */
	exchange: Exchange;
	/** A peer that serves the well-known documents. */
	origin: Origin;
	/** The Origin `name` of the cast (a publisher by default), for a test that needs more than one. */
	origins: (name?: CastName) => Promise<Origin>;
	/** A reserved address that fails the test if it sees a connection. */
	blocked: Blocked;
	keys: Keys;
	agent: Agent;
	client: NewClient;
	/** The client a user supplies, pointed at a peer. */
	ownClient: (peer: Peer) => OwnClient;
	clock: NewClock;
}

/** The `peers` fixture. */
export interface Peers {
	(name: ExchangeName): Promise<Exchange>;
	(name: CastName, opts?: PeerOptions): Promise<Peer>;
}

const EXCHANGES: readonly CastName[] = ["exchange", "exchange-a", "exchange-b"];

export const test = base.extend<Fixtures>({
	peers: async ({ onTestFinished }, use) => {
		const start = async (name: CastName, opts?: PeerOptions): Promise<Peer> => {
			const peer = EXCHANGES.includes(name) ? await Exchange.startNamed(name) : await Peer.start(name, opts);
			onTestFinished(() => peer.close());
			return peer;
		};
		await use(start as Peers);
	},
	peer: async ({ peers }, use) => {
		await use(await peers("peer"));
	},
	exchange: async ({ peers }, use) => {
		await use(await peers("exchange"));
	},
	origins: async ({ onTestFinished }, use) => {
		await use(async (name) => {
			const origin = await Origin.startOrigin(name);
			onTestFinished(() => origin.close());
			return origin;
		});
	},
	origin: async ({ origins }, use) => {
		await use(await origins());
	},
	blocked: async ({ onTestFinished }, use) => {
		const blocked = await Blocked.start();
		onTestFinished(async () => {
			const connections = blocked.connections;
			await blocked.close();
			baseExpect(connections, "the guard let a dial through to the blocked target").toBe(0);
		});
		await use(blocked);
	},
	keys: async ({ task: _task }, use) => {
		await use(Object.assign((name: string) => namedKey(name), { fromSeed: keyFromSeed }));
	},
	agent: async ({ keys }, use) => {
		await use(agentOf(await keys("agent")));
	},
	client: async ({ agent }, use) => {
		await use((peer, config) => buildClient(agent, peer, config));
	},
	ownClient: async ({ onTestFinished }, use) => {
		await use((peer) => {
			const own = ownClientFor(peer);
			onTestFinished(() => own.dispatcher.close());
			return own;
		});
	},
	clock: async ({ onTestFinished }, use) => {
		await use((at) => new Clock(at, onTestFinished));
	},
});
