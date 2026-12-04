package resolvers_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// The content leg, driven through its public surface against a real HTTP server.
// The server verifies the proof the way the edge does — rebuilding the signature
// base from the raw request line and the Signature-Input as received — so these
// tests assert the wire contract rather than the SDK agreeing with itself.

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

func TestContentFetcher_PresentsAVerifiableProof(t *testing.T) {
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

func TestContentFetcher_MIMEFallback(t *testing.T) {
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
			srv := servedBy(t, answer)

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
func TestContentFetcher_RefusesRedirectsAndNeverContactsTheTarget(t *testing.T) {
	target := servedBy(t, harness.Bytes([]byte("attacker content")))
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

// A URL that does not survive re-serialization is refused BEFORE anything is
// signed or sent, because the proof covers the verbatim string and a mismatch
// would surface at the edge as an undifferentiated 403.
func TestContentFetcher_RefusesANonRoundTripStableURLWithoutSending(t *testing.T) {
	srv := servedBy(t, harness.Bytes([]byte("never served")))

	// A RAW space in the path. The signed-URL contract covers scheme/host/path as
	// opaque bytes, so an Exchange can mint exactly this — but the request line
	// escapes it to %20, so the bytes sent would not be the bytes the proof covers.
	// (A percent-escape does NOT trip this: the URL value preserves the raw path.)
	_, err := fetcherFor(srv, resolvers.ContentFetchOptions{}).
		Fetch(context.Background(), srv.URL+"/a b/doc", newPopSigner(t))
	if err == nil {
		t.Fatal("expected the unstable URL to be refused")
	}
	var ferr *resolvers.FetchError
	if !errors.As(err, &ferr) || ferr.Failure != resolvers.FetchMalformed {
		t.Errorf("error = %v, want a FetchMalformed FetchError", err)
	}
	if n := len(srv.Requests()); n != 0 {
		t.Errorf("server was contacted %d times; the refusal must be local", n)
	}
}

// The proof is minted after the URL check, so a signer failure means nothing left
// the process.
func TestContentFetcher_UnsignableProofSendsNothing(t *testing.T) {
	srv := harness.NewPeer(t)

	custodyDown := errors.New("custody backend unavailable")
	signer := newPopSigner(t)
	signer.err = custodyDown

	_, err := fetcherFor(srv, resolvers.ContentFetchOptions{}).
		Fetch(context.Background(), srv.URL+"/doc", signer)
	var ferr *resolvers.FetchError
	if !errors.As(err, &ferr) || ferr.Failure != resolvers.FetchNotSignable {
		t.Fatalf("error = %v, want a FetchNotSignable FetchError", err)
	}
	if !errors.Is(err, custodyDown) {
		t.Error("the custody cause must stay reachable through errors.Is")
	}
	if n := len(srv.Requests()); n != 0 {
		t.Errorf("server was contacted %d times; an unsignable fetch must send nothing", n)
	}
}

// An oversized body is DETECTED, not truncated: content that looks whole but is
// not is worse than a refusal, because it has been paid for.
func TestContentFetcher_OversizedBodyIsDetectedNotTruncated(t *testing.T) {
	srv := servedBy(t, harness.Bytes(make([]byte, 64)))

	_, err := fetcherFor(srv, resolvers.ContentFetchOptions{MaxBytes: 16}).
		Fetch(context.Background(), srv.URL+"/doc", newPopSigner(t))
	var ferr *resolvers.FetchError
	if !errors.As(err, &ferr) || ferr.Failure != resolvers.FetchTooLarge {
		t.Fatalf("error = %v, want a FetchTooLarge FetchError", err)
	}
}

// A body exactly at the cap is served, so the boundary is inclusive.
func TestContentFetcher_BodyAtTheCapIsServed(t *testing.T) {
	srv := servedBy(t, harness.Bytes(make([]byte, 16)))

	got, err := fetcherFor(srv, resolvers.ContentFetchOptions{MaxBytes: 16}).
		Fetch(context.Background(), srv.URL+"/doc", newPopSigner(t))
	if err != nil {
		t.Fatalf("a body exactly at the cap must be served: %v", err)
	}
	if len(got.Body) != 16 {
		t.Errorf("body length = %d, want 16", len(got.Body))
	}
}

func TestContentFetcher_EdgeRefusal(t *testing.T) {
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
			srv := servedBy(t, harness.Bytes([]byte(tc.body)).WithStatus(http.StatusForbidden))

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
func TestContentFetcher_ARefusalCarriesItsHeaderFields(t *testing.T) {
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
			srv := servedBy(t, harness.Bytes(nil).WithStatus(tc.status).
				WithHeader(helpers.AcceptSignatureHeader, helpers.PoPAcceptSignature))

			ferr := fetchRefused(t, srv)
			if ferr.Status != tc.status {
				t.Errorf("Status = %d, want %d", ferr.Status, tc.status)
			}
			if !tc.carried {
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
		})
	}
}

// No credential may reach a log or an error string: the signed URL carries sig,
// kid, exp and agent_id in its query.
func TestContentFetcher_ErrorsCarryNoCredential(t *testing.T) {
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
func TestContentFetcher_StampsTheCorrelationHeader(t *testing.T) {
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
func TestContentFetcher_SendsNoCorrelationHeaderWithoutAMint(t *testing.T) {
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

// hangingSigner stands in for a custody backend that has stopped answering: it
// blocks until the context it was given is done, and reports why.
type hangingSigner struct{}

func (hangingSigner) SignFetch(ctx context.Context, _ string) (helpers.AgentBinding, error) {
	<-ctx.Done()
	return helpers.AgentBinding{}, ctx.Err()
}

// The fetch deadline covers PROOF MINTING, not just the round trip.
//
// The proof is minted while the request is being built, and a ProofSigner is
// application code that may reach a custody backend bounded only by that backend's
// own client. So the deadline is derived before the request is built rather than
// around the transport: derived after, "bounds one content fetch" would be untrue
// against a degraded custody service, and a batch would pay that cost once per
// item with nothing to stop it.
//
// The sibling option test bounds a slow EDGE, which the transport's own deadline
// already handles — it stays green if the ordering here is reversed. This one
// blocks in the signer, which is the only place that tells the two apart.
func TestContentFetcher_TheDeadlineCoversProofMinting(t *testing.T) {
	srv := servedBy(t, harness.Bytes([]byte("must never be reached")))

	f := fetcherFor(srv, resolvers.ContentFetchOptions{Timeout: 50 * time.Millisecond})

	// Run off the test goroutine and give up on our own terms. The failure this
	// guards against is not a slow fetch, it is one that NEVER RETURNS: the signer
	// waits on a context that, without the deadline, nothing ever cancels. Called
	// inline, a regression would hang until the whole suite panicked ten minutes
	// later; here it is a named failure in five seconds.
	type result struct {
		err error
	}
	done := make(chan result, 1)
	go func() {
		_, err := f.Fetch(context.Background(), srv.URL+"/doc?agent_id=tp", hangingSigner{})
		done <- result{err: err}
	}()

	var err error
	select {
	case r := <-done:
		err = r.err
	case <-time.After(5 * time.Second):
		t.Fatal("Fetch never returned; the configured deadline did not cover proof minting")
	}

	if err == nil {
		t.Fatal("a signer that never answers must not produce a successful fetch")
	}
	// The classification a caller branches on: no request left, so this is not a
	// refusal by the edge and not a transport failure.
	var fe *resolvers.FetchError
	if !errors.As(err, &fe) {
		t.Fatalf("error = %v, want a *FetchError", err)
	}
	if fe.Failure != resolvers.FetchNotSignable {
		t.Errorf("failure = %v, want FetchNotSignable", fe.Failure)
	}
	// The load-bearing assertion. Without it this test would pass on any signer
	// error at all, rather than on the CONFIGURED deadline being what stopped it.
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want the configured deadline to be the cause", err)
	}
	if n := len(srv.Requests()); n != 0 {
		t.Errorf("the edge was contacted %d time(s); no request leaves on this path", n)
	}
}
