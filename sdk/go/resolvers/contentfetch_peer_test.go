package resolvers_test

// The content leg against a live edge on the peer network: the fetcher reaches the edge
// through its own guarded transport, trusting the run's test CA through RootCAs. The edge
// verifies the proof the way a real one does, rebuilding the signature base from the raw
// request line and the Signature-Input as received, so these tests assert the wire
// contract rather than the SDK agreeing with itself. The tests that send nothing are in
// contentfetch_test.go.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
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
	// The proof is a Web Bot Auth signature: its covered Signature-Agent member names the agent's directory.
	directory := resolvers.WBADirectoryURL("https", "agent.example")
	if got := r.Header.Get(helpers.SignatureAgentHeader); got != `sig1="`+directory+`"` {
		t.Errorf("Signature-Agent = %q, want the agent's member", got)
	}
	// The edge rebuilds @target-uri from the raw request line it received.
	target := "https://" + r.Host + r.URL.RequestURI()
	base := `"@method": ` + r.Method + "\n" +
		`"@target-uri": ` + target + "\n" +
		`"signature-agent";key="sig1": "` + directory + `"` + "\n" +
		`"@signature-params": ` + rawParams
	if !ed25519.Verify(pubBytes, []byte(base), sig) {
		t.Errorf("proof does not verify over the base the edge reconstructs:\n%s", base)
	}
}

func betweenQuotes(s, key string) string {
	at := strings.Index(s, key)
	if at < 0 {
		return ""
	}
	rest, ok := strings.CutPrefix(s[at:], key+`"`)
	if !ok {
		return ""
	}
	end := strings.Index(rest, `"`)
	if end < 0 {
		return ""
	}
	return rest[:end]
}

// fetcherFor builds a content fetcher that trusts the peer's test CA through the SDK's trust
// parameter, and reaches the peer through the guarded client the SDK builds.
func fetcherFor(p *harness.Peer, opts resolvers.ContentFetchOptions) *resolvers.ContentFetcher {
	opts.RootCAs = p.Trust
	return resolvers.NewContentFetcher(opts)
}

// fetchRefused fetches /doc from srv and returns the FetchError it must end in, a
// FetchRefused one.
func fetchRefused(t *testing.T, srv *harness.Peer) *resolvers.FetchError {
	t.Helper()
	_, err := fetcherFor(srv, resolvers.ContentFetchOptions{}).
		Fetch(context.Background(), srv.URL+"/doc", newPopSigner(t))
	var ferr *resolvers.FetchError
	if !errors.As(err, &ferr) || ferr.Failure != resolvers.FetchRefused {
		t.Fatalf("error = %v, want a FetchRefused FetchError", err)
	}
	return ferr
}

func TestPeerContentFetcher_PresentsAVerifiableProof(t *testing.T) {
	signer := newPopSigner(t)
	srv := harness.NewPeer(t)
	srv.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verifyProofLikeTheEdge(t, r)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html>licensed</html>"))
	}))

	got, err := fetcherFor(srv, resolvers.ContentFetchOptions{}).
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
			answer := harness.Bytes([]byte("bytes"))
			if header != "" {
				answer = answer.WithHeader("Content-Type", header)
			} else {
				// An absent Content-Type is the case under test, so the answer
				// carries none and the server sniffs none.
				answer = answer.WithoutContentType()
			}
			srv := harness.AnsweringPeer(t, answer)

			got, err := fetcherFor(srv, resolvers.ContentFetchOptions{}).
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
	target := harness.AnsweringPeer(t, harness.Bytes([]byte("attacker content")))
	origin := harness.NewPeer(t, harness.Named("exchange"))
	origin.Answer(harness.Redirect(target.URL + "/stolen"))

	_, err := fetcherFor(origin, resolvers.ContentFetchOptions{}).
		Fetch(context.Background(), origin.URL+"/doc", newPopSigner(t))
	if err == nil {
		t.Fatal("expected the redirect to be refused")
	}
	var ferr *resolvers.FetchError
	if !errors.As(err, &ferr) || ferr.Failure != resolvers.FetchUnreachable {
		t.Errorf("error = %v, want a FetchUnreachable FetchError", err)
	}
	if n := len(target.Requests()); n != 0 {
		t.Errorf("redirect target was contacted %d times; it must never be reached", n)
	}
}

// An oversized body is DETECTED, not truncated: content that looks whole but is
// not is worse than a refusal, because it has been paid for.
func TestPeerContentFetcher_OversizedBodyIsDetectedNotTruncated(t *testing.T) {
	srv := harness.AnsweringPeer(t, harness.Bytes(make([]byte, 64)))

	_, err := fetcherFor(srv, resolvers.ContentFetchOptions{MaxBytes: 16}).
		Fetch(context.Background(), srv.URL+"/doc", newPopSigner(t))
	var ferr *resolvers.FetchError
	if !errors.As(err, &ferr) || ferr.Failure != resolvers.FetchTooLarge {
		t.Fatalf("error = %v, want a FetchTooLarge FetchError", err)
	}
}

// A body exactly at the cap is served, so the boundary is inclusive.
func TestPeerContentFetcher_BodyAtTheCapIsServed(t *testing.T) {
	srv := harness.AnsweringPeer(t, harness.Bytes(make([]byte, 16)))

	got, err := fetcherFor(srv, resolvers.ContentFetchOptions{MaxBytes: 16}).
		Fetch(context.Background(), srv.URL+"/doc", newPopSigner(t))
	if err != nil {
		t.Fatalf("a body exactly at the cap must be served: %v", err)
	}
	if len(got.Body) != 16 {
		t.Errorf("body length = %d, want 16", len(got.Body))
	}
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
			srv := harness.AnsweringPeer(t, harness.Bytes([]byte(tc.body)).WithStatus(http.StatusForbidden))

			ferr := fetchRefused(t, srv)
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
			srv := harness.AnsweringPeer(t, harness.Bytes(nil).WithStatus(tc.status).
				WithHeader(helpers.AcceptSignatureHeader, helpers.PoPAcceptSignature))

			ferr := fetchRefused(t, srv)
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
	target := harness.NewPeer(t)
	origin := harness.NewPeer(t, harness.Named("exchange"))
	origin.Answer(harness.Redirect(target.URL + "/stolen?sig=REDIRECTSECRET"))

	_, err := fetcherFor(origin, resolvers.ContentFetchOptions{}).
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
	srv := harness.NewPeer(t)
	srv.AnswerFunc(func(r harness.Request) harness.Answer {
		got, _ = r.Header(helpers.RequestIDHeader)
		return harness.Bytes([]byte("ok"))
	})

	f := fetcherFor(srv, resolvers.ContentFetchOptions{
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
	srv := harness.NewPeer(t)
	srv.AnswerFunc(func(r harness.Request) harness.Answer {
		_, present = r.Header(helpers.RequestIDHeader)
		return harness.Bytes([]byte("ok"))
	})

	f := fetcherFor(srv, resolvers.ContentFetchOptions{})
	if _, err := f.Fetch(context.Background(), srv.URL+"/doc?agent_id=tp", signer); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if present {
		t.Errorf("%s was sent with no mint configured", helpers.RequestIDHeader)
	}
}
