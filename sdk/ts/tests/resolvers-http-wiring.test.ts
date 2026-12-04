// Transport-WIRING coverage for the SSRF-guarded default transport (guardedFetchFor).
// The ADDRESS decision is corpus-locked in resolvers-ssrf.parity.test.ts; this
// file proves the non-address wiring the corpus can't express as data: a non-2xx
// is surfaced as a status (not a crash / misclassification), and — now that the
// transport runs on undici — every REDIRECT hop is re-vetted through the same
// guarded connector (a redirect to an internal address is refused mid-chain, and
// a redirect into a non-http(s) scheme is refused deny-by-default). Cross-language
// parity: sdk/go TestGuardedWBAClientSurfacesNon2xx / …RefusesRedirect* and sdk/
// python test_guarded_client_non_2xx… / …refuses_redirect_to_{ftp,internal}.
//
// A document read asks the transport not to follow and follows redirects itself
// (fetch.ts), calling the transport once per hop, so through fetchStrict each hop is
// dialed — and refused — by the same guarded connector, and the reader's own cap and
// scheme checks apply on top. The direct calls of the transport guardedFetchFor({})
// returns exercise its interceptor, which still bounds a caller that uses it without the
// reader.
//
// The peer is on public address space the guard passes, so every case dials it through the
// real guard. allowedScheme stays real too, so the deny-by-default scheme allowlist is
// genuinely enforced.
import { describe } from "vitest";
import { DirectoryUnavailable } from "../resolvers/errors.ts";
import { fetchSoft, fetchStrict, guardedFetchFor, SsrfBlockedError } from "../resolvers/http.ts";
import { MAX_REDIRECTS } from "../resolvers/ssrf.ts";
import { Answer } from "./harness/answers.ts";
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
		await expect(fetchStrict(guardedFetchFor({ ca: peer.trust }), peer.urlFor(PATH))).rejects.toBeInstanceOf(
			DirectoryUnavailable,
		);
		expect(peer.requests).toHaveLength(1);
	});
});
