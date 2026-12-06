package core_test

// The signing transport under test, its signer and window, and what it sent.

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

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
