// The read's wiring over a real socket, which the address corpus cannot express as data:
// a non-2xx is surfaced as a status rather than a crash, the redirect chain is bounded to the
// shared cap, and a redirect to a scheme other than http and https is refused with
// scheme_refused. Cross-language parity: sdk/go
// TestPeerGuardedClientSurfacesNon2xx / TestPeerGuardedClientFollowsTheSharedRedirectCorpus
// / TestPeerGuardedClientRefusesRedirectScheme and sdk/python
// test_a_non_2xx_is_a_status_not_a_crash / test_a_redirect_to_ftp_is_a_directory_outage.
//
// A document read asks the transport not to follow and follows redirects itself
// (fetch.ts), calling the transport once per hop, so through fetchStrict each hop is
// dialed — and refused — by the same guarded connector, and the reader's own cap and
// scheme checks apply on top. The direct calls of the transport guardedFetchFor({})
// returns exercise its interceptor, which still bounds a caller that uses it without the
// reader.
//
// The peer is on public address space the guard passes, so every case dials it through the
// real guard, and a redirect to another scheme is refused with scheme_refused.
import { describe } from "vitest";
import { DirectoryUnavailable } from "../resolvers/errors.ts";
import { fetchSoft, fetchStrict, guardedFetchFor, SsrfBlockedError } from "../resolvers/http.ts";
import { MAX_REDIRECTS } from "../resolvers/ssrf.ts";
import { refusalReason } from "../src/refusal.ts";
import { Answer } from "./harness/answers.ts";
import { rejection } from "./harness/client.ts";
import { expect, test } from "./harness/test.ts";

const PATH = "/.well-known/x";

describe("guardedFetchFor transport wiring", () => {
	test("surfaces a non-2xx as a status, and the taxonomy classifies it (no crash)", async ({ peer }) => {
		// Regression parity with Python's opener bug: a non-2xx must not throw an
		// unmapped error. undici owns the status machine, so the guarded transport returns
		// the status; fetchStrict maps it to a fail-closed outage; fetchSoft drops the
		// refresh (revocation poller safe).
		peer.answer(Answer.bytes("nope", 404));
		const url = peer.urlFor(PATH);
		const fetch = guardedFetchFor({ ca: peer.trust });
		const resp = await fetch(url);
		expect(resp.status).toBe(404);
		await expect(fetchStrict(fetch, url)).rejects.toBeInstanceOf(DirectoryUnavailable);
		expect(await fetchSoft(fetch, url)).toBeUndefined();
	});
});

describe("guardedFetchFor redirect wiring", () => {
	test("re-vets every redirect hop — a 302 to an internal address is refused mid-chain", async ({ peer }) => {
		// The peer is allowed and 169.254/16 is not, so the refusal can only come from
		// re-checking the redirect target: undici follows the 302 and re-dials
		// 169.254.169.254 through the SAME guarded connector, which refuses the IMDS hop.
		// Proves the rebinding window is closed on the redirect host too.
		peer.answer(Answer.redirect("http://169.254.169.254/latest/meta-data/"));
		const url = peer.urlFor(PATH);
		const fetch = guardedFetchFor({ ca: peer.trust });
		await expect(fetch(url)).rejects.toBeInstanceOf(SsrfBlockedError);
		await expect(fetchStrict(fetch, url)).rejects.toBeInstanceOf(DirectoryUnavailable);
		// Positive control: the first hop reached the peer on each read.
		expect(peer.requests).toHaveLength(2);
	});

	test("bounds the redirect chain to the shared cap (follows at the cap, refuses one over)", async ({ peer }) => {
		// /n redirects to /(n-1); /0 is the terminal 200. The guarded agent carries the
		// redirect-cap interceptor (maxRedirections = MAX_REDIRECTS), so a chain exactly
		// at the cap reaches its 200 terminal and one hop over is not followed —
		// surfacing as an ordinary non-2xx (fail-closed at fetchStrict). This is the
		// real-dial confirmation the client honors the shared redirect corpus.
		peer.answer((req) => {
			const n = Number.parseInt(req.path.slice(1), 10) || 0;
			return n > 0 ? Answer.redirect(`/${n - 1}`) : Answer.json({});
		});
		const fetch = guardedFetchFor({ ca: peer.trust });
		// Exactly at the cap: followed to the 200 terminal.
		expect((await fetch(peer.urlFor(`/${MAX_REDIRECTS}`))).status).toBe(200);
		// One hop over the cap: not followed → non-2xx → fail-closed outage.
		await expect(fetchStrict(fetch, peer.urlFor(`/${MAX_REDIRECTS + 1}`))).rejects.toBeInstanceOf(DirectoryUnavailable);
	});

	test("refuses a redirect into a non-http(s) scheme (deny-by-default)", async ({ peer }) => {
		// undici has no transport for ftp/telnet/gopher/…, so following such a redirect
		// is a WHATWG-fetch network error — the maintained-client form of the scheme
		// allowlist, no hand-rolled redirect handler. The ftp target is never dialed.
		peer.answer(Answer.redirect("ftp://ftp.example.com/secret"));
		const err = await rejection(
			fetchStrict(guardedFetchFor({ ca: peer.trust }), peer.urlFor(PATH)),
			DirectoryUnavailable,
		);
		expect(refusalReason(err)).toBe("scheme_refused");
		expect(peer.requests).toHaveLength(1);
	});
});
