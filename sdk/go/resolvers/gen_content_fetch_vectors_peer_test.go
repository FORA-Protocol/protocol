//go:build peernet

package resolvers_test

// Content-leg golden-vector emitter.
//
// The delivery fetch is the one leg where the peer's own words are promoted over the
// SDK's classification: an edge that refuses a bound GET answers a small JSON object, and
// the token in it becomes the reason a caller branches on. That makes three decisions
// cross-language, and none of them is obvious from reading either side alone.
//
// Which answers are a REFUSAL and which are something else. A 4xx and a 5xx are both the
// edge saying no; an oversized body is not — the edge did nothing wrong and the URL is
// still good, so a caller can retry with a larger budget rather than treating the
// purchase as lost.
//
// Which tokens the SDK will repeat. The refusal body is written by the host just fetched
// from. Unchecked, a publisher could answer any few kilobytes of text and have it render
// as though the SDK had said it, so anything that is not token-shaped falls back to the
// failure class, which the SDK does own.
//
// What a Content-Type means. The media type is the content's; the charset belongs to
// whoever decodes the bytes, and a body with no usable header is labelled rather than
// sniffed — the caller is told what the publisher said, and "unknown" is a true answer
// where a guess might not be.
//
// Every vector is DERIVED by driving the real ContentFetcher against a server that
// answers the case, so the corpus records what the oracle does rather than a description
// of it. The Python and TypeScript clients fold this leg into their fetch verb and replay
// the same projection through their own failure type.
//
// The reading vectors need a live edge, so this emitter is a peer test: its drift check
// runs in the peer suite (scripts/peer-suites.sh go). The record types are declared beside
// the in-process replay, content_fetch_corpus_test.go.
//
// Verification no-op by default (asserts the committed file matches a fresh emit);
// (re)writes under FORA_UPDATE_VECTORS=1. TEST INFRASTRUCTURE.

import (
	"context"
	"errors"
	"net/http"
	"os"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// urlRefusalCases enumerate the delivery URLs refused before any dial. None of them
// reaches the network: a parse failure and the round-trip check run before the request
// exists, and the scheme guard sits above the dial in the RoundTripper.
func urlRefusalCases() []struct {
	name string
	url  string
} {
	return []struct {
		name string
		url  string
	}{
		// A value no parser can read. The class is the whole message: redaction itself
		// needs a parseable value, so nothing about it is safe to name.
		{"unparseable_escape", "https://edge.test/%zz"},
		{"unparseable_ipv6_bracket", "https://[::1/asset"},
		// Parseable, and unusable for a reason a parse does not see. Which side of the
		// line each of these falls on is the whole reason this list is captured rather
		// than described.
		{"out_of_range_port", "https://edge.test:99999999999/asset"},
		// Zero parses as a port everywhere and is one nowhere. It is checked rather than
		// left to the parse, because the rule is the rule and not whatever each language's
		// parser happens to refuse.
		{"zero_port", "https://edge.test:0/asset"},
		// Parseable, but names no scheme — which is not the same thing, and the two
		// have no reason to share a class.
		{"schemeless_host_and_path", "edge.test/asset"},
		{"relative_path_only", "/asset"},
		// A scheme this SDK will not carry a proof of possession over.
		{"plaintext_scheme", "http://edge.test/asset"},
		{"non_http_scheme", "ftp://edge.test/asset"},
		// A URL that does not survive re-serialization: the proof covers @target-uri as
		// the verbatim string while the request line carries what it re-serializes to, so
		// the edge could only answer an undifferentiated 403.
		{"not_round_trip_stable", "https://edge.test/a b/asset"},
	}
}

// contentFetchCases enumerate the delivery answers whose reading must not drift.
func contentFetchCases() []struct {
	name        string
	status      int
	body        string
	contentType string
} {
	return []struct {
		name        string
		status      int
		body        string
		contentType string
	}{
		// Success, and what the media type reduces to.
		{"ok_plain_text", 200, "the licensed bytes", "text/plain; charset=utf-8"},
		{"ok_content_type_uppercased", 200, "{}", "Application/JSON"},
		{"ok_no_content_type", 200, "raw", ""},
		{"ok_content_type_unparseable", 200, "raw", "not a media type; ;"},
		// The rule's own edges, and why it is stated rather than delegated. A malformed
		// PARAMETER cannot discard a good media type — the parameters are the part this
		// is defined to ignore — and a bare token with no slash is not a media type.
		{"ok_content_type_malformed_parameter", 200, "raw", "text/plain; ;"},
		{"ok_content_type_empty_parameter_section", 200, "raw", "text/plain;"},
		{"ok_content_type_space_before_parameters", 200, "raw", "text/plain ; charset=utf-8"},
		{"ok_content_type_no_slash", 200, "raw", "text"},
		{"ok_content_type_subtype_with_suffix", 200, "raw", "image/svg+xml"},

		// A refusal carrying a token the SDK is willing to repeat.
		{"refused_with_token", 403, `{"error":"denied","reason":"url_expired"}`, "application/json"},
		{"refused_token_with_digits", 403, `{"error":"denied","reason":"agent_key_mismatch2"}`, "application/json"},

		// A refusal whose "reason" is not a token. The body is the publisher's; prose,
		// an uppercase value, a leading digit and a wrong JSON type all fall back to the
		// class rather than rendering as though the SDK had said them.
		{"refused_prose_reason", 403, `{"reason":"Access denied by our WAF. Contact support."}`, "application/json"},
		{"refused_uppercase_reason", 403, `{"reason":"URL_EXPIRED"}`, "application/json"},
		{"refused_leading_digit_reason", 403, `{"reason":"4xx"}`, "application/json"},
		{"refused_reason_not_a_string", 403, `{"reason":42}`, "application/json"},
		{"refused_no_reason_member", 403, `{"error":"denied"}`, "application/json"},
		// A token with a trailing newline. Every anchor here means end-of-INPUT, so it is
		// not token-shaped — and the token is echoed into a caller's logs, so an anchor
		// that admitted the newline would be admitting log injection. Python's `$` does,
		// which is why this is a vector rather than a comment.
		{"refused_reason_trailing_newline", 403, "{\"reason\":\"url_expired\\n\"}", "application/json"},
		{"refused_body_not_json", 403, "<html>403</html>", "text/html"},
		{"refused_empty_body", 401, "", ""},

		// A server fault is still the edge saying no: it answered.
		{"refused_server_error", 500, `{"reason":"internal"}`, "application/json"},
	}
}

// TestPeerGenerateContentFetchVectors emits the content-leg golden corpus.
func TestPeerGenerateContentFetchVectors(t *testing.T) {
	doc := map[string]any{
		"note": "Delivery answers and what a client must read out of them, derived by " +
			"driving the real ContentFetcher. `reason` is the edge's own token, repeated " +
			"only when it is token-shaped; `reason_of` is what a caller branches on. " +
			"`url_refusals` records the other half: URLs declined before any dial, and " +
			"which of them is the URL's own permanent fault rather than a dial that did " +
			"not happen.",
		"vectors":      buildContentFetchVectors(t),
		"url_refusals": buildURLRefusalVectors(t),
	}
	if os.Getenv("FORA_UPDATE_VECTORS") == "1" {
		if err := vectorio.Write(contentFetchVectorsPath, doc); err != nil {
			t.Fatalf("write %s: %v", contentFetchVectorsPath, err)
		}
		return
	}
	stale, err := vectorio.Stale(contentFetchVectorsPath, doc)
	if err != nil {
		t.Fatalf("read %s: %v", contentFetchVectorsPath, err)
	}
	if stale {
		t.Fatalf("%s is stale; re-run with FORA_UPDATE_VECTORS=1 to regenerate", contentFetchVectorsPath)
	}
}

func buildURLRefusalVectors(t *testing.T) []urlRefusalVector {
	t.Helper()
	// The default fetcher, which is the point: the scheme gate is what refuses a plaintext
	// or non-http delivery URL. Nothing here dials, so the address pin never resolves a name.
	fetcher := resolvers.NewContentFetcher(resolvers.ContentFetchOptions{})
	out := make([]urlRefusalVector, 0, len(urlRefusalCases()))
	for _, c := range urlRefusalCases() {
		_, err := fetcher.Fetch(context.Background(), c.url, stubProofSigner{})
		if err == nil {
			t.Fatalf("%s: %q was not refused", c.name, c.url)
		}
		var ferr *resolvers.FetchError
		if !errors.As(err, &ferr) {
			t.Fatalf("%s: fetch failed with an untyped error: %v", c.name, err)
		}
		out = append(out, urlRefusalVector{
			Name:     c.name,
			URL:      c.url,
			Failure:  ferr.Failure.String(),
			ReasonOf: ferr.ReasonOf(),
		})
	}
	return out
}

// answeringEdge is a delivery edge on the peer network that answers every request with
// status, body and contentType, or with no Content-Type at all when contentType is empty.
func answeringEdge(t *testing.T, status int, body, contentType string) *peernet.Peer {
	t.Helper()
	return peernet.Serve(t, func(*peernet.Peer) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if contentType != "" {
				w.Header().Set("Content-Type", contentType)
			} else {
				// Suppressed rather than merely unset: net/http sniffs a type from the
				// first bytes when the handler names none, which would make the
				// no-header case record a header after all.
				w.Header()["Content-Type"] = nil
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		})
	})
}

func buildContentFetchVectors(t *testing.T) []contentFetchVector {
	t.Helper()
	out := make([]contentFetchVector, 0, len(contentFetchCases()))
	for _, c := range contentFetchCases() {
		edge := answeringEdge(t, c.status, c.body, c.contentType)
		content, err := resolvers.NewContentFetcher(resolvers.ContentFetchOptions{RootCAs: edge.RootCAs}).
			Fetch(context.Background(), edge.URL+"/asset", stubProofSigner{})

		vector := contentFetchVector{
			Name: c.name, Status: c.status, Body: c.body, ContentType: c.contentType,
		}
		if err == nil {
			vector.OK = true
			vector.MIMEType = content.MIMEType
		} else {
			var ferr *resolvers.FetchError
			if !errors.As(err, &ferr) {
				t.Fatalf("%s: fetch failed with an untyped error: %v", c.name, err)
			}
			vector.Failure = ferr.Failure.String()
			vector.Reason = ferr.Reason
			vector.ReasonOf = ferr.ReasonOf()
		}
		if vector.OK {
			vector.ReasonOf = ""
		}
		out = append(out, vector)
	}
	return out
}
