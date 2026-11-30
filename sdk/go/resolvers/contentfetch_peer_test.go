//go:build peernet

package resolvers_test

// The content leg against a live edge on the peer network: the fetcher reaches the edge
// through its own guarded transport, trusting the run's test CA through RootCAs. The
// edge verifies the proof the way a real one does, rebuilding the signature base from the
// raw request line and the Signature-Input as received, so these tests assert the wire
// contract rather than the SDK agreeing with itself.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// verifyProofLikeTheEdge reproduces the offline three-way identity check a
// code-capable edge runs: the presented key's thumbprint must equal the keyid on
// the signature, and the signature must verify over a base rebuilt from the raw
// request line.
func verifyProofLikeTheEdge(t *testing.T, r *http.Request) {
	t.Helper()
	presented := r.Header.Get(helpers.AgentKeyHeader)
	if presented == "" {
		t.Error("request carries no agent key header")
		return
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(presented)
	if err != nil {
		t.Errorf("agent key is not base64url-no-pad: %v", err)
		return
	}
	sigInput := r.Header.Get("Signature-Input")
	rawParams, ok := strings.CutPrefix(sigInput, "sig1=")
	if !ok {
		t.Errorf("unexpected Signature-Input label: %q", sigInput)
		return
	}
	keyID := betweenQuotes(rawParams, "keyid=")
	thumb, err := helpers.Thumbprint(pubBytes)
	if err != nil {
		t.Errorf("thumbprint presented key: %v", err)
		return
	}
	if keyID != thumb {
		t.Errorf("keyid %q is not the presented key's thumbprint %q", keyID, thumb)
	}
	sigValue := r.Header.Get("Signature")
	encoded := strings.TrimSuffix(strings.TrimPrefix(sigValue, "sig1=:"), ":")
	sig, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Errorf("signature is not standard base64: %v", err)
		return
	}
	// The proof is a Web Bot Auth signature: its Signature-Agent member names the
	// agent's directory and is covered.
	if got := r.Header.Get(helpers.SignatureAgentHeader); got != `sig1="https://agent.example"` {
		t.Errorf("Signature-Agent = %q, want the agent's member", got)
	}
	// The edge rebuilds @target-uri from the raw request line it received.
	target := "https://" + r.Host + r.URL.RequestURI()
	base := `"@method": ` + r.Method + "\n" +
		`"@target-uri": ` + target + "\n" +
		`"signature-agent";key="sig1": "https://agent.example"` + "\n" +
		`"@signature-params": ` + rawParams
	if !ed25519.Verify(pubBytes, []byte(base), sig) {
		t.Errorf("proof does not verify over the base the edge reconstructs:\n%s", base)
	}
}

func betweenQuotes(s, key string) string {
	rest, ok := strings.CutPrefix(s[strings.Index(s, key):], key+`"`)
	if !ok {
		return ""
	}
	end := strings.Index(rest, `"`)
	if end < 0 {
		return ""
	}
	return rest[:end]
}

// edgeFetcher builds a fetcher from opts that trusts the run's test CA, so it reaches
// edge, and every other peer of the run, through its own guarded transport.
func edgeFetcher(edge *peernet.Peer, opts resolvers.ContentFetchOptions) *resolvers.ContentFetcher {
	opts.RootCAs = edge.RootCAs
	return resolvers.NewContentFetcher(opts)
}

// edgeServing is a delivery edge that answers every request with h.
func edgeServing(t *testing.T, h http.HandlerFunc) *peernet.Peer {
	t.Helper()
	return peernet.Serve(t, func(*peernet.Peer) http.Handler { return h })
}

func TestPeerContentFetcher_PresentsAVerifiableProof(t *testing.T) {
	signer := newPopSigner(t)
	srv := edgeServing(t, func(w http.ResponseWriter, r *http.Request) {
		verifyProofLikeTheEdge(t, r)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html>licensed</html>"))
	})

	got, err := edgeFetcher(srv, resolvers.ContentFetchOptions{}).
		Fetch(context.Background(), srv.URL+"/doc?agent_id=tp", signer)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if string(got.Body) != "<html>licensed</html>" {
		t.Errorf("body = %q", got.Body)
	}
	if got.MIMEType != "text/html" {
		t.Errorf("MIMEType = %q, want the media type with parameters stripped", got.MIMEType)
	}
	if got.URL != srv.URL+"/doc?agent_id=tp" {
		t.Errorf("URL = %q, want the fetched URL echoed back", got.URL)
	}
}

func TestPeerContentFetcher_MIMEFallback(t *testing.T) {
	tests := map[string]string{
		"":                 "application/octet-stream",
		"not a media type": "application/octet-stream",
		"application/pdf":  "application/pdf",
	}
	for header, want := range tests {
		t.Run("content-type "+header, func(t *testing.T) {
			signer := newPopSigner(t)
			srv := edgeServing(t, func(w http.ResponseWriter, _ *http.Request) {
				if header != "" {
					w.Header().Set("Content-Type", header)
				} else {
					// net/http sniffs a type on write unless the header is
					// explicitly suppressed, and an absent Content-Type is the case
					// under test.
					w.Header()["Content-Type"] = nil
				}
				_, _ = w.Write([]byte("bytes"))
			})

			got, err := edgeFetcher(srv, resolvers.ContentFetchOptions{}).
				Fetch(context.Background(), srv.URL+"/doc", signer)
			if err != nil {
				t.Fatalf("fetch: %v", err)
			}
			if got.MIMEType != want {
				t.Errorf("MIMEType = %q, want %q", got.MIMEType, want)
			}
		})
	}
}

// A redirect is refused, and the crucial half of the assertion is that the target
// is never contacted: following one would hand a fresh proof of possession of the
// agent's key to whatever host the first hop named.
func TestPeerContentFetcher_RefusesRedirectsAndNeverContactsTheTarget(t *testing.T) {
	var targetHits atomic.Int64
	target := edgeServing(t, func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		_, _ = w.Write([]byte("attacker content"))
	})

	origin := edgeServing(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/stolen", http.StatusFound)
	})

	_, err := edgeFetcher(origin, resolvers.ContentFetchOptions{}).
		Fetch(context.Background(), origin.URL+"/doc", newPopSigner(t))
	if err == nil {
		t.Fatal("expected the redirect to be refused")
	}
	var ferr *resolvers.FetchError
	if !errors.As(err, &ferr) || ferr.Failure != resolvers.FetchUnreachable {
		t.Errorf("error = %v, want a FetchUnreachable FetchError", err)
	}
	if n := targetHits.Load(); n != 0 {
		t.Errorf("redirect target was contacted %d times; it must never be reached", n)
	}
}

// An oversized body is DETECTED, not truncated: content that looks whole but is
// not is worse than a refusal, because it has been paid for.
func TestPeerContentFetcher_OversizedBodyIsDetectedNotTruncated(t *testing.T) {
	srv := edgeServing(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 64))
	})

	_, err := edgeFetcher(srv, resolvers.ContentFetchOptions{MaxBytes: 16}).
		Fetch(context.Background(), srv.URL+"/doc", newPopSigner(t))
	var ferr *resolvers.FetchError
	if !errors.As(err, &ferr) || ferr.Failure != resolvers.FetchTooLarge {
		t.Fatalf("error = %v, want a FetchTooLarge FetchError", err)
	}
}

// A body exactly at the cap is served, so the boundary is inclusive.
func TestPeerContentFetcher_BodyAtTheCapIsServed(t *testing.T) {
	srv := edgeServing(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 16))
	})

	got, err := edgeFetcher(srv, resolvers.ContentFetchOptions{MaxBytes: 16}).
		Fetch(context.Background(), srv.URL+"/doc", newPopSigner(t))
	if err != nil {
		t.Fatalf("a body exactly at the cap must be served: %v", err)
	}
	if len(got.Body) != 16 {
		t.Errorf("body length = %d, want 16", len(got.Body))
	}
}

// refusedFetch fetches from an edge answering with h and returns the FetchRefused
// error the fetch must end in.
func refusedFetch(t *testing.T, h http.HandlerFunc) *resolvers.FetchError {
	t.Helper()
	srv := edgeServing(t, h)
	_, err := edgeFetcher(srv, resolvers.ContentFetchOptions{}).
		Fetch(context.Background(), srv.URL+"/doc", newPopSigner(t))
	var ferr *resolvers.FetchError
	if !errors.As(err, &ferr) || ferr.Failure != resolvers.FetchRefused {
		t.Fatalf("error = %v, want a FetchRefused FetchError", err)
	}
	return ferr
}

func TestPeerContentFetcher_EdgeRefusal(t *testing.T) {
	tests := map[string]struct {
		body       string
		wantReason string
	}{
		"token surfaces":              {`{"error":"forbidden","reason":"pop_expired"}`, "pop_expired"},
		"non token shaped is dropped": {`{"reason":"You are not allowed, friend."}`, ""},
		"absent reason is dropped":    {`{"error":"forbidden"}`, ""},
		"unparseable body is dropped": {`not json at all`, ""},
		"oversized body is dropped":   {`{"reason":"` + strings.Repeat("a", 8192) + `"}`, ""},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			ferr := refusedFetch(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(tc.body))
			})
			if ferr.Status != http.StatusForbidden {
				t.Errorf("Status = %d, want 403", ferr.Status)
			}
			if ferr.Reason != tc.wantReason {
				t.Errorf("Reason = %q, want %q", ferr.Reason, tc.wantReason)
			}
			// The class is owned by this SDK and is always available.
			wantFallback := tc.wantReason
			if wantFallback == "" {
				wantFallback = "refused"
			}
			if got := ferr.ReasonOf(); got != wantFallback {
				t.Errorf("ReasonOf() = %q, want %q", got, wantFallback)
			}
		})
	}
}

// A FetchError carries the header fields of the edge's error answer and of no other
// answer. A 304, or a 3xx the client cannot follow because it names no Location,
// reaches the refusal branch with its status and still carries none.
func TestPeerContentFetcher_ARefusalCarriesItsHeaderFields(t *testing.T) {
	tests := map[string]struct {
		status  int
		carried bool
	}{
		"a refused proof is asked for again": {http.StatusUnauthorized, true},
		"not modified carries none":          {http.StatusNotModified, false},
		"a redirect naming no location":      {http.StatusFound, false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			ferr := refusedFetch(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(helpers.AcceptSignatureHeader, helpers.PoPAcceptSignature)
				w.WriteHeader(tc.status)
			})
			if ferr.Status != tc.status {
				t.Errorf("Status = %d, want %d", ferr.Status, tc.status)
			}
			assertCarriedAcceptSignature(t, ferr, tc.carried)
		})
	}
}

// assertCarriedAcceptSignature fails unless ferr carries the edge's Accept-Signature,
// unrendered in its message, when carried is true, and no header field at all when it
// is false.
func assertCarriedAcceptSignature(t *testing.T, ferr *resolvers.FetchError, carried bool) {
	t.Helper()
	if !carried {
		if ferr.Header != nil {
			t.Errorf("Header = %v, want nil", ferr.Header)
		}
		return
	}
	if got := ferr.Header.Get(helpers.AcceptSignatureHeader); got != helpers.PoPAcceptSignature {
		t.Errorf("Accept-Signature = %q, want %q", got, helpers.PoPAcceptSignature)
	}
	if strings.Contains(ferr.Error(), helpers.PoPAcceptSignature) {
		t.Errorf("the message renders the edge's header value: %s", ferr.Error())
	}
}

// No credential may reach a log or an error string: the signed URL carries sig,
// kid, exp and agent_id in its query.
func TestPeerContentFetcher_ErrorsCarryNoCredential(t *testing.T) {
	target := peernet.Serve(t, peernet.NotFound)
	origin := edgeServing(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/stolen?sig=REDIRECTSECRET", http.StatusFound)
	})

	_, err := edgeFetcher(origin, resolvers.ContentFetchOptions{}).
		Fetch(context.Background(), origin.URL+"/doc?sig=ORIGINSECRET&agent_id=tp", newPopSigner(t))
	if err == nil {
		t.Fatal("expected a refusal")
	}
	for _, leak := range []string{"ORIGINSECRET", "REDIRECTSECRET", "sig=", "agent_id="} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error string leaks %q: %s", leak, err)
		}
	}
}

// The delivery GET carries the correlation header when a mint is supplied.
//
// This leg is the one that needs it most and is the one that would silently lose
// it: the RPC legs correlate through an interceptor, which a plain GET never
// traverses. A delivery edge that mints its own id when the header is absent then
// records a refusal under a value nothing on this side can join it to — and the
// delivery leg is where those refusals are diagnosed.
func TestPeerContentFetcher_StampsTheCorrelationHeader(t *testing.T) {
	signer := newPopSigner(t)
	var got string
	srv := edgeServing(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get(helpers.RequestIDHeader)
		_, _ = w.Write([]byte("ok"))
	})

	f := edgeFetcher(srv, resolvers.ContentFetchOptions{
		RequestID: func() string { return "req-abc123" },
	})
	if _, err := f.Fetch(context.Background(), srv.URL+"/doc?agent_id=tp", signer); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if got != "req-abc123" {
		t.Errorf("%s = %q, want the injected mint's value", helpers.RequestIDHeader, got)
	}
}

// With no mint the header is ABSENT rather than invented. This tier holds no clock
// and no random source of its own — every such thing is injected — so a fetcher
// built without a mint must not conjure an id the caller cannot correlate against.
func TestPeerContentFetcher_SendsNoCorrelationHeaderWithoutAMint(t *testing.T) {
	signer := newPopSigner(t)
	present := true
	srv := edgeServing(t, func(w http.ResponseWriter, r *http.Request) {
		_, present = r.Header[http.CanonicalHeaderKey(helpers.RequestIDHeader)]
		_, _ = w.Write([]byte("ok"))
	})

	f := edgeFetcher(srv, resolvers.ContentFetchOptions{})
	if _, err := f.Fetch(context.Background(), srv.URL+"/doc?agent_id=tp", signer); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if present {
		t.Errorf("%s was sent with no mint configured", helpers.RequestIDHeader)
	}
}
