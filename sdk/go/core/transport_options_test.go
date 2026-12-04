package core_test

// The SigningTransport options. The sigwindow constructors are tested in
// sigwindow_test.go.
//
// The tests cover each option (the signing window, the clock, which a set window
// overrides, appending a signature, the Signature-Agent member, the signer source,
// covering an earlier signature and the sign predicate) and the default behavior.
//
// Transport-neutrality rule (TestCoreConnectrpcFree): this file imports NO
// connectrpc.com/* — core must stay Connect-free.

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/wbadir"
)

// ---------------------------------------------------------------------------
// Test doubles / factories.
// ---------------------------------------------------------------------------

// newTransport is the signing transport of signer, with opts, whose base is a connection
// that trusts peer: what it sends is what peer records.
func newTransport(t *testing.T, peer *harness.Peer, signer helpers.Signer, opts ...core.SigningOption) harness.Sender {
	t.Helper()
	return core.NewSigningTransport(signer, harness.OwnTransport(t, peer.Target), opts...)
}

// bodiedRequest builds a minimal POST request with a non-empty body directed
// at the given path of base. The body must be non-nil for the signing transport to sign.
func bodiedRequest(t *testing.T, base, path string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, base+path,
		io.NopCloser(bytes.NewReader([]byte(`{"test":true}`))))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header = make(http.Header)
	return req
}

// discoverPath is the procedure the bodied requests of these tests are directed at.
const discoverPath = "/fora.exchange.v1.ExchangeService/DiscoverResources"

// sendBodied sends a bodied request for path of peer through tr, with edit applied to its
// header first, and returns what the transport returned.
func sendBodied(t *testing.T, tr harness.Sender, peer *harness.Peer, path string, edit ...func(http.Header)) error {
	t.Helper()
	req := bodiedRequest(t, peer.URL, path)
	for _, e := range edit {
		e(req.Header)
	}
	_, err := harness.Send(tr, req)
	return err
}

// lastSent returns the request the peer received last, and fails tb when it received none.
func lastSent(t *testing.T, peer *harness.Peer) harness.Request {
	t.Helper()
	reqs := peer.Requests()
	if len(reqs) == 0 {
		t.Fatal("the request did not reach the peer")
	}
	return reqs[len(reqs)-1]
}

// assertNothingSent fails t when the peer received a request. Its positive control is a
// request through a transport that signs without fault, which the peer must then receive:
// without it a peer that records nothing would pass.
func assertNothingSent(t *testing.T, peer *harness.Peer) {
	t.Helper()
	if got := peer.Paths(); len(got) != 0 {
		t.Errorf("the peer received %v, want nothing", got)
	}
	control := newTransport(t, peer, testSigner(t), core.WithSignatureAgent(testDir))
	if err := sendBodied(t, control, peer, discoverPath); err != nil {
		t.Fatalf("the control request: %v", err)
	}
	if got := len(peer.Requests()); got != 1 {
		t.Fatalf("the peer received %d requests after the control, want only the control", got)
	}
}

// testSigner returns the signer over a fresh key, under its thumbprint keyid.
func testSigner(t *testing.T) helpers.Signer {
	t.Helper()
	signer, _ := stack.Signer(t, harness.Key(t, "transport-options"))
	return signer
}

// testDir is the key-directory origin the transports under test sign as.
const testDir = "https://agent.example.com"

// fixedWindow returns a core.Window that always supplies the same pair of
// unix-seconds values. Used to assert that WithWindow injects the supplied
// values into the emitted Signature-Input.
func fixedWindow(created, expires int64) core.Window {
	return func() (int64, int64) { return created, expires }
}

// ---------------------------------------------------------------------------
// (a) WithWindow — injects created/expires into the produced Signature-Input.
// ---------------------------------------------------------------------------

// TestWithWindow_InjectsCreatedExpiresIntoSignatureInput pins that a transport
// constructed with WithWindow(fixedWindow(c,e)) produces a Signature-Input
// header whose created and expires values match c and e respectively.
func TestWithWindow_InjectsCreatedExpiresIntoSignatureInput(t *testing.T) {
	t.Parallel()
	peer := harness.NewPeer(t)
	const wantCreated int64 = 1_700_000_000
	const wantExpires int64 = 1_700_000_300

	tr := newTransport(t, peer, testSigner(t), core.WithSignatureAgent(testDir),
		core.WithWindow(fixedWindow(wantCreated, wantExpires)),
	)

	if err := sendBodied(t, tr, peer, discoverPath); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}

	sigInput := peer.Only(t).Get("Signature-Input")
	if sigInput == "" {
		t.Fatal("Signature-Input must be present on a signed /fora.* request")
	}
	wantC := `created=1700000000`
	wantE := `expires=1700000300`
	if !strings.Contains(sigInput, wantC) {
		t.Errorf("Signature-Input = %q; want it to contain %q", sigInput, wantC)
	}
	if !strings.Contains(sigInput, wantE) {
		t.Errorf("Signature-Input = %q; want it to contain %q", sigInput, wantE)
	}
}

// TestWithClock_DoesNotOverrideWithWindow pins that WithClock only sets the clock of
// the default window: with WithWindow present, in either order, the request carries
// the injected window's pair, not one read from the clock.
func TestWithClock_DoesNotOverrideWithWindow(t *testing.T) {
	t.Parallel()
	clock := core.WithClock(harness.NewClock(t, time.Unix(1_600_000_000, 0)).Now)
	window := core.WithWindow(fixedWindow(1_700_000_000, 1_700_000_030))
	peer := harness.NewPeer(t)
	for name, opts := range map[string][]core.SigningOption{
		"clock first":  {clock, window},
		"window first": {window, clock},
	} {
		tr := newTransport(t, peer, testSigner(t),
			append([]core.SigningOption{core.WithSignatureAgent(testDir)}, opts...)...)
		if err := sendBodied(t, tr, peer, discoverPath); err != nil {
			t.Fatalf("%s: RoundTrip: %v", name, err)
		}
		if got := lastSent(t, peer).Get("Signature-Input"); !strings.Contains(got, ";created=1700000000;expires=1700000030") {
			t.Errorf("%s: Signature-Input = %q; want the WithWindow pair", name, got)
		}
	}
}

// ---------------------------------------------------------------------------
// (b) WithAppendSigner — always appends regardless of existing Signature.
// ---------------------------------------------------------------------------

// TestWithAppendSigner_AppendsSigOnPreSignedRequest pins that a transport built
// with WithAppendSigner always calls helpers.AppendSignature — even on a
// request that already carries an incoming Signature header — so the relayed
// chain grows by one, never replacing sig1.
func TestWithAppendSigner_AppendsSigOnPreSignedRequest(t *testing.T) {
	t.Parallel()
	peer := harness.NewPeer(t)
	tr := newTransport(t, peer, testSigner(t), core.WithSignatureAgent(testDir), core.WithAppendSigner())

	// Pre-stamp a synthetic sig1 to simulate a relayed request.
	err := sendBodied(t, tr, peer, discoverPath, func(h http.Header) {
		h.Set("Signature-Input", `sig1=("@method" "@target-uri");created=1700000000`)
		h.Set("Signature", `sig1=:AAAA:`)
		h.Set("Content-Digest", "sha-256=:AAAA:")
	})
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	sent := peer.Only(t)
	sigInput := sent.Get("Signature-Input")
	sig := sent.Get("Signature")
	// AppendSignature produces sig2; both sig1= and sig2= must appear.
	if !strings.Contains(sigInput, "sig1=") {
		t.Errorf("Signature-Input = %q; original sig1= must be preserved", sigInput)
	}
	if !strings.Contains(sigInput, "sig2=") {
		t.Errorf("Signature-Input = %q; appended sig2= must be present", sigInput)
	}
	if !strings.Contains(sig, "sig1=") || !strings.Contains(sig, "sig2=") {
		t.Errorf("Signature = %q; must contain both sig1 and sig2", sig)
	}
}

// TestWithAppendSigner_AppendsSigOnFreshRequest pins that WithAppendSigner on a
// fresh (unsigned) request still produces a valid sig1 — AppendSignature
// degrades to a fresh sig1 when no incoming signature is present.
func TestWithAppendSigner_AppendsSigOnFreshRequest(t *testing.T) {
	t.Parallel()
	peer := harness.NewPeer(t)
	tr := newTransport(t, peer, testSigner(t), core.WithSignatureAgent(testDir), core.WithAppendSigner())

	if err := sendBodied(t, tr, peer, discoverPath); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	sigInput := peer.Only(t).Get("Signature-Input")
	if !strings.Contains(sigInput, "sig1=") {
		t.Errorf("Signature-Input = %q; fresh AppendSigner request must produce sig1", sigInput)
	}
}

// TestSigningTransport_NonceIs64Bytes pins the nonce length widely deployed Web
// Bot Auth verifiers require: 64 random bytes, 86 base64url characters.
func TestSigningTransport_NonceIs64Bytes(t *testing.T) {
	t.Parallel()
	peer := harness.NewPeer(t)
	tr := newTransport(t, peer, testSigner(t), core.WithSignatureAgent(testDir))
	if err := sendBodied(t, tr, peer, discoverPath); err != nil {
		t.Fatal(err)
	}
	in := peer.Only(t).Get("Signature-Input")
	i := strings.Index(in, `;nonce="`)
	if i < 0 {
		t.Fatalf("no nonce in %s", in)
	}
	nonce := in[i+len(`;nonce="`):]
	nonce = nonce[:strings.IndexByte(nonce, '"')]
	raw, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil || len(raw) != 64 {
		t.Fatalf("nonce %q decodes to %d bytes (%v), want 64", nonce, len(raw), err)
	}
}

// TestWithSignerSource_SignsAsTheSourcesIdentity pins the per-request signer: the
// signature names the source's key and directory, and two identical requests from
// one source in the same second carry distinct signatures.
func TestWithSignerSource_SignsAsTheSourcesIdentity(t *testing.T) {
	t.Parallel()
	peer := harness.NewPeer(t)
	signer := testSigner(t)
	src := func(_ context.Context, req *http.Request) (helpers.Signer, string, error) {
		return signer, "https://" + req.Header.Get("X-Tenant") + ".agents.example", nil
	}
	frozen := harness.NewClock(t, time.Unix(1_700_000_000, 0))
	tr := newTransport(t, peer, nil, core.WithSignerSource(src),
		core.WithWindow(core.ClockWindow(frozen.Now, time.Minute)))
	sigs := make([]string, 0, 2)
	for range 2 {
		err := sendBodied(t, tr, peer, discoverPath, func(h http.Header) { h.Set("X-Tenant", "alice") })
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		sent := lastSent(t, peer)
		if got := sent.Get("Signature-Agent"); got != `sig1="`+wbadir.URL("https://alice.agents.example")+`"` {
			t.Errorf("Signature-Agent = %q; want the source's directory", got)
		}
		if !strings.Contains(sent.Get("Signature-Input"), `keyid="`+signer.KeyID()+`"`) {
			t.Errorf("Signature-Input does not name the source's key: %s", sent.Get("Signature-Input"))
		}
		sigs = append(sigs, sent.Get("Signature"))
	}
	if sigs[0] == sigs[1] {
		t.Error("two identical requests in one second carry the same signature; the second is a replay")
	}
}

// TestWithSignatureAgent_AppendsBesideTheEarlierMember pins that a second signer
// adds its own member beside the agent's, which stays byte-for-byte untouched so
// the agent's signature still verifies.
func TestWithSignatureAgent_AppendsBesideTheEarlierMember(t *testing.T) {
	t.Parallel()
	peer := harness.NewPeer(t)
	agent := newTransport(t, peer, testSigner(t), core.WithSignatureAgent("https://agent.example.com"))
	if err := sendBodied(t, agent, peer, discoverPath); err != nil {
		t.Fatalf("agent RoundTrip: %v", err)
	}
	signed := peer.Only(t).Replay(t, peer.URL)
	relay := newTransport(t, peer, testSigner(t), core.WithSignatureAgent("https://broker.example.com"))
	if _, err := harness.Send(relay, signed); err != nil {
		t.Fatalf("relay RoundTrip: %v", err)
	}
	want := `sig1="` + wbadir.URL(
		"https://agent.example.com",
	) + `", sig2="` + wbadir.URL(
		"https://broker.example.com",
	) + `"`
	if got := lastSent(t, peer).Get("Signature-Agent"); got != want {
		t.Errorf("Signature-Agent = %q; want %q", got, want)
	}
}

// TestWithSignerSource_AnErrorSendsNothing pins that a source that fails, or
// names no signer, stops the request before the base transport.
func TestWithSignerSource_AnErrorSendsNothing(t *testing.T) {
	t.Parallel()
	peer := harness.NewPeer(t)
	for name, src := range map[string]core.SignerSource{
		"error": func(context.Context, *http.Request) (helpers.Signer, string, error) {
			return nil, "", errors.New("no identity for this caller")
		},
		"no signer": func(context.Context, *http.Request) (helpers.Signer, string, error) { return nil, testDir, nil },
	} {
		tr := newTransport(t, peer, nil, core.WithSignerSource(src))
		if err := sendBodied(t, tr, peer, discoverPath); err == nil {
			t.Errorf("%s: RoundTrip succeeded", name)
		}
	}
	assertNothingSent(t, peer)
}

// TestWithCoverPrevious_CoversTheEarlierSignature pins the forwarder's option: an
// appended signature covers the earlier one's Signature and Signature-Input
// members and its components.
func TestWithCoverPrevious_CoversTheEarlierSignature(t *testing.T) {
	t.Parallel()
	peer := harness.NewPeer(t)
	agent := newTransport(t, peer, testSigner(t), core.WithSignatureAgent(testDir))
	if err := sendBodied(t, agent, peer, discoverPath); err != nil {
		t.Fatal(err)
	}
	signed := peer.Only(t).Replay(t, peer.URL)
	fwd := newTransport(t, peer, testSigner(t), core.WithSignatureAgent("https://relay.example.com"),
		core.WithAppendSigner(), core.WithCoverPrevious())
	if _, err := harness.Send(fwd, signed); err != nil {
		t.Fatal(err)
	}
	in := lastSent(t, peer).Get("Signature-Input")
	at := strings.Index(in, "sig2=")
	if at < 0 {
		t.Fatalf("no sig2 in %s", in)
	}
	sig2 := in[at:]
	for _, want := range []string{
		`"signature";key="sig1"`, `"signature-input";key="sig1"`, `"signature-agent";key="sig1"`,
	} {
		if !strings.Contains(sig2, want) {
			t.Errorf("sig2 does not cover %s: %s", want, sig2)
		}
	}
}

// ---------------------------------------------------------------------------
// (d) WithSignPredicate — skips signing when predicate returns false.
// ---------------------------------------------------------------------------

// TestWithSignPredicate_SkipsSigningWhenFalse pins that a transport built with
// WithSignPredicate(neverSign) passes the request through unsigned when the
// predicate returns false, regardless of path or body presence.
func TestWithSignPredicate_SkipsSigningWhenFalse(t *testing.T) {
	t.Parallel()
	peer := harness.NewPeer(t)
	neverSign := func(_ *http.Request) bool { return false }
	tr := newTransport(
		t,
		peer,
		testSigner(t),
		core.WithSignatureAgent(testDir),
		core.WithSignPredicate(neverSign),
	)

	if err := sendBodied(t, tr, peer, discoverPath); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if got := peer.Only(t).Get("Signature-Input"); got != "" {
		t.Errorf("Signature-Input = %q; want empty — predicate returned false so request must NOT be signed", got)
	}
}

// TestWithSignPredicate_SignsWhenTrue pins that a transport built with
// WithSignPredicate(alwaysSign) signs even a path that the default predicate
// would not sign (i.e. a non-/fora.* path).
func TestWithSignPredicate_SignsWhenTrue(t *testing.T) {
	t.Parallel()
	peer := harness.NewPeer(t)
	alwaysSign := func(_ *http.Request) bool { return true }
	tr := newTransport(
		t,
		peer,
		testSigner(t),
		core.WithSignatureAgent(testDir),
		core.WithSignPredicate(alwaysSign),
	)

	// /other.* path — default behavior would skip it, but predicate overrides.
	if err := sendBodied(t, tr, peer, "/other.service/Method"); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if got := peer.Only(t).Get("Signature-Input"); got == "" {
		t.Errorf("Signature-Input is empty; predicate returned true so request MUST be signed")
	}
}

// (e, compat) Default (no option) signs any bodied request — compat pin.
// ---------------------------------------------------------------------------

// TestDefaultBehavior_SignsBodiedRequest pins that a transport constructed with
// NO options still signs any bodied request, preserving the pre-option compat
// contract. This is the fail-open guard: adding new options must NOT change the
// default behavior.
func TestDefaultBehavior_SignsBodiedRequest(t *testing.T) {
	t.Parallel()
	peer := harness.NewPeer(t)
	tr := newTransport(t, peer, testSigner(t), core.WithSignatureAgent(testDir)) // zero options

	if err := sendBodied(t, tr, peer, discoverPath); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if got := peer.Only(t).Get("Signature-Input"); got == "" {
		t.Error("Signature-Input must be present on a bodied request with the default (no-option) transport")
	}
}
