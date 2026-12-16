// The verbs that route by the offer: a usage report and a dispute go to the Exchange the message names.
//
// Driven against a peer on the peer network, as client.test.ts is.

import { describe } from "vitest";
import { refusalReason } from "../src/refusal.ts";
import { ProtocolVersion } from "../src/wire.ts";
import { Answer } from "./harness/answers.ts";
import { callError } from "./harness/client.ts";
import type { ClientFixtures } from "./harness/clients.ts";
import type { Exchange } from "./harness/exchange.ts";
import { expect, test } from "./harness/test.ts";

// A client of the home peer whose verbs route through `resolveEndpoint`, by default to the
// exchange, recording in `asked` each host the default is asked for.
const homeClient = (
	fx: ClientFixtures & { exchange: Exchange },
	resolveEndpoint?: (host: string) => Promise<string>,
	asked: string[] = [],
) => {
	fx.exchange.answer(Answer.json({ ver: ProtocolVersion, report_id: "r-1", dispute_id: "d-1" }));
	const toExchange = async (host: string) => {
		asked.push(host);
		return fx.exchange.url;
	};
	return fx.client(fx.peer, { endpointResolver: { resolveEndpoint: resolveEndpoint ?? toExchange } });
};

describe("the offer-derived leg", () => {
	test("routes a usage report to the Exchange the report itself names", async ({ peer, exchange, client }) => {
		const asked: string[] = [];
		const c = homeClient({ peer, exchange, client }, undefined, asked);

		await c.reportUsage({ exchange: exchange.host, transaction_id: "t-1" });

		// Never the configured home Exchange: the destination came off the signed message.
		expect(asked).toEqual([exchange.host]);
		expect(exchange.only().path).toBe("/fora.v1.ExchangeService/ReportUsage");
		expect(peer.requests).toEqual([]);
		const body = exchange.only().json();
		expect(body.idempotency_key).toBeTypeOf("string");
	});

	test("keeps an idempotency key the caller already put on the message", async ({ peer, exchange, client }) => {
		const c = homeClient({ peer, exchange, client });

		await c.reportUsage({ exchange: exchange.host, idempotency_key: "mine" });

		// Discarding it would turn each of the caller's retries into a fresh report, which
		// is the double-counting the field exists to prevent.
		expect(exchange.only().json().idempotency_key).toBe("mine");
	});

	test("routes a dispute the same way", async ({ peer, exchange, client }) => {
		const asked: string[] = [];
		const c = homeClient({ peer, exchange, client }, undefined, asked);

		await c.dispute({
			exchange: exchange.host,
			transaction_id: "t-1",
			report_id: "r-1",
			reason: "DISPUTE_REASON_DELIVERY_FAILED",
		});

		expect(asked).toEqual([exchange.host]);
		expect(exchange.only().path).toBe("/fora.v1.ExchangeService/DisputeTransaction");
	});
});

describe("the offer-derived leg: refusals", () => {
	test("refuses to resolve anything but a bare domain, before anything is sent", async ({ peer, exchange, client }) => {
		const c = homeClient({ peer, exchange, client });

		for (const target of ["", "issuer.test/path", "https://issuer.test"]) {
			const err = await callError(c.reportUsage({ exchange: target }));
			expect(err.kind).toBe("not_sent");
		}
		expect(exchange.requests).toHaveLength(0);
	});

	test.for([
		"exchange.example.",
		"exchange_example",
		"[2001:db8::1]",
	])("reads the Exchange host %s as the wire carries one, and refuses it before anything is sent", async (target, {
		peer,
		exchange,
		client,
	}) => {
		// A trailing root dot, an underscore and a bracketed IPv6 literal are hosts a URL can
		// hold that the wire rule refuses (isBareDomain, Go's ParseHost): each is refused as
		// invalid_host before the resolver is asked, as the Go oracle refuses it.
		const c = homeClient({ peer, exchange, client });

		const err = await callError(c.reportUsage({ exchange: target }));

		expect(err.kind).toBe("not_sent");
		expect(refusalReason(err)).toBe("invalid_host");
		expect(exchange.requests).toHaveLength(0);
	});

	test("tells a resolver's verdict from its transport failure", async ({ peer, exchange, client }) => {
		const verdict = homeClient({ peer, exchange, client }, async () => {
			const { NoEndpoint } = await import("../resolvers/errors.ts");
			throw new NoEndpoint("issuer.test advertises no endpoint");
		});
		await expect(verdict.reportUsage({ exchange: exchange.host })).rejects.toMatchObject({ kind: "not_sent" });

		const flaky = homeClient({ peer, exchange, client }, async () => {
			throw new Error("dial tcp: connection refused");
		});
		// A momentary outage must not read as "we declined to send this, do not retry" —
		// that would permanently drop a usage report.
		await expect(flaky.reportUsage({ exchange: exchange.host })).rejects.toMatchObject({ kind: "unreachable" });
	});

	test("does not send when the manifest's version is refused", async ({ peer, exchange, client }) => {
		// A manifest whose version the reader refuses is a VERDICT: the manifest was
		// fetched and parsed, and nothing about a retry changes the version served.
		// Mirrors the Go taxonomy test for the same refusal.
		const { ManifestVersionRefused } = await import("../resolvers/errors.ts");
		const c = homeClient({ peer, exchange, client }, async () => {
			throw new ManifestVersionRefused('ver "2.0" has major 2, accept major 1');
		});
		const err = await callError(c.reportUsage({ exchange: exchange.host }));
		expect(err.kind).toBe("not_sent");
		// The route flattens the resolver's error into the cause message; the
		// refusal's wording must survive so an operator can tell it from an outage.
		expect((err.cause as Error).message).toContain("accept major 1");
		expect(exchange.requests).toHaveLength(0);
	});
});
