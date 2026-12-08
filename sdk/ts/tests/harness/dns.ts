// Names the run's DNS server answers (scripts/peer-dns.py): each name spells its answer, and
// the SDK resolves it through the platform's resolver, as it resolves any name. Only the peer
// network has that server.

import { randomUUID } from "node:crypto";

import network from "../../../parity/peer-network.json" with { type: "json" };
import { OUTSIDE, resolvesTo } from "./peer-material.ts";

/** An answer with no address: the name exists and holds no address record. */
export const NO_ADDRESS = "nodata";

/** No such name. */
export const NO_ANSWER = "nxdomain";

/** The answer label for `answer`. A zoned address is refused, because a DNS record holds no
 * zone. */
function label(answer: string): string {
	if (answer === NO_ADDRESS || answer === NO_ANSWER) return answer;
	if (answer.includes("%")) throw new Error(`a DNS record holds no zone: ${answer}`);
	return `a${answer.replaceAll(":", "-").replaceAll(".", "o")}z`;
}

/** A name of its own that the run's DNS server answers with `answers`: addresses, or one of
 * NO_ADDRESS and NO_ANSWER. */
export function dnsName(...answers: string[]): string {
	return [`n${randomUUID().replaceAll("-", "")}`, ...answers.map(label), network.dns_zone].join(".");
}

/** How many times the DNS server was asked for the address of `name`. */
export async function timesAsked(name: string): Promise<number> {
	const records = await resolvesTo(`asked.${name}`).catch((err: unknown) => {
		throw new Error(`no DNS server answers for ${name} (${String(err)}); ${OUTSIDE}`);
	});
	return Number(records[0]?.split(".")[3]);
}
