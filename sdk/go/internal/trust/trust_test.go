package trust_test

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/trust"
)

// Harden turns off everything in a TLS configuration that would stop it verifying its
// peer, and keeps what the caller chose for its trust: the roots and the client
// certificates.
func TestHardenKeepsTheRootsAndRestoresVerification(t *testing.T) {
	roots := x509.NewCertPool()
	cert := tls.Certificate{Certificate: [][]byte{{1}}}
	in := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "elsewhere.example",
		KeyLogWriter:       io.Discard,
		Time:               func() time.Time { return time.Unix(0, 0) },
		MinVersion:         tls.VersionTLS10,
		RootCAs:            roots,
		Certificates:       []tls.Certificate{cert},
	}

	out := trust.Harden(in)

	if out.InsecureSkipVerify || out.ServerName != "" || out.KeyLogWriter != nil || out.Time != nil {
		t.Errorf("a setting that stops verification survived: %+v", out)
	}
	if out.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %#x, want TLS 1.2", out.MinVersion)
	}
	if out.RootCAs != roots || len(out.Certificates) != 1 {
		t.Errorf("the roots or the client certificate were dropped: %+v", out)
	}
	if !in.InsecureSkipVerify || in.MinVersion != tls.VersionTLS10 {
		t.Error("the caller's own configuration was changed")
	}
}

// A nil configuration stays nil, for net/http's own verifying defaults, and a minimum
// version above TLS 1.2 is kept.
func TestHardenLeavesNilAndHigherMinimumsAlone(t *testing.T) {
	if trust.Harden(nil) != nil {
		t.Error("a nil configuration must stay nil, for net/http's own verifying defaults")
	}
	if got := trust.Harden(&tls.Config{MinVersion: tls.VersionTLS13}).MinVersion; got != tls.VersionTLS13 {
		t.Errorf("a higher MinVersion was lowered to %#x", got)
	}
}

// A transport built over a base keeps no setting that turns verification off.
func TestTransportOverABaseVerifies(t *testing.T) {
	base := harness.GuardedBase(t)
	base.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	got := trust.Transport(base, nil).TLSClientConfig
	if got.InsecureSkipVerify {
		t.Fatal("the transport built over the base skips verification")
	}
	if !base.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("the caller's base was changed")
	}
}
