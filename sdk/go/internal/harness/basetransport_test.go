package harness_test

import (
	"crypto/x509"
	"errors"
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

func TestGuardedBaseIsEmptyUnlessGivenOptions(t *testing.T) {
	bare := harness.GuardedBase(t)
	if bare.TLSClientConfig != nil || bare.Proxy != nil || bare.DialTLSContext != nil {
		t.Fatalf("an empty base holds settings: %+v", bare)
	}
}

func TestGuardedBaseHoldsTheRootsAndTheProxyItWasGiven(t *testing.T) {
	const proxy = "http://proxy.invalid:3128"
	roots := x509.NewCertPool()
	base := harness.GuardedBase(t, harness.BaseRoots(roots), harness.BaseProxy(proxy))
	if base.TLSClientConfig == nil || base.TLSClientConfig.RootCAs != roots {
		t.Fatalf("the base's roots are not the pool it was given: %+v", base.TLSClientConfig)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://exchange.test/", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := base.Proxy(req); err != nil || got.String() != proxy {
		t.Fatalf("the base's proxy answers %v, %v; want %v", got, err, proxy)
	}
}

// recordingTB records the failures a subject reports, so a test can show that the subject
// reports one.
type recordingTB struct {
	testing.TB
	failed bool
}

func (r *recordingTB) Errorf(string, ...any) { r.failed = true }

// A transport the SDK honoured the dialer of would dial through it, which fails the test
// and refuses the dial; here a plain client uses the transport, so it does.
func TestGuardedBaseDialersFailTheTestAndRefuseTheDial(t *testing.T) {
	peer := harness.NewPeer(t)
	for name, opt := range map[string]harness.BaseOption{
		"the dialer with a context": harness.BaseTLSDialer(),
		"the legacy dialer":         harness.BaseLegacyTLSDialer(),
	} {
		t.Run(name, func(t *testing.T) {
			rec := &recordingTB{TB: t}
			client := harness.ClientOver(t, harness.GuardedBase(rec, opt))
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, peer.URL, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			if resp, err := client.Do(req); err == nil {
				_ = resp.Body.Close()
				t.Fatal("a request through the refusing dialer succeeded")
			}
			if !rec.failed {
				t.Fatal("using the base's own TLS dialer did not fail the test")
			}
		})
	}
}

func TestClientOverUsesTheTransportItIsGiven(t *testing.T) {
	peer := harness.NewPeer(t)
	own := harness.OwnClient(t, peer.Target)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, peer.URLFor("/x"), http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := harness.ClientOver(t, own.Transport).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("a client over the peer-trusting transport got %d, want 404", resp.StatusCode)
	}
	if got := len(peer.Paths()); got != 1 {
		t.Fatalf("the peer received %d requests, want 1", got)
	}
}

func TestTrustOnDefaultTransportAcceptsThePeerOnlyForTheTest(t *testing.T) {
	peer := harness.NewPeer(t)
	reach := func(t *testing.T) error {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, peer.URLFor("/x"), http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		// A copy of the default transport as it stands now, without the proxy the
		// environment names: the check is of its TLS settings.
		global, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			t.Fatalf("http.DefaultTransport is %T, want *http.Transport", http.DefaultTransport)
		}
		tr := global.Clone()
		tr.Proxy = nil
		defer tr.CloseIdleConnections()
		resp, err := harness.ClientOver(t, tr).Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	peer.Untrusted(t, reach(t))
	t.Run("trusted", func(t *testing.T) {
		harness.TrustOnDefaultTransport(t, peer.Target)
		if err := reach(t); err != nil {
			t.Fatalf("the default transport refused the peer it was made to trust: %v", err)
		}
	})
	var unknown x509.UnknownAuthorityError
	if err := reach(t); !errors.As(err, &unknown) {
		t.Fatalf("after the test the default transport got %v, want it to verify the certificate again", err)
	}
}
