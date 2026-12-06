package connect_test

// WithPeerTransport, the caller's own transport for the two legs that dial a peer
// another party named: a supplied transport is used exactly as given, and the https
// check stays above it. The supplied transport is the harness's own client for a peer,
// which trusts the run's test CA and nothing else. The SDK client holds no WithRootCAs,
// so a request that reaches the peer proves the leg dialled the supplied transport and
// built none of its own: the same client without the option fails the handshake against
// the test CA.

import (
	"context"
	"crypto/x509"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// issuerPeer is a peer that answers a usage report with the report id r-1 and a delivery
// fetch of /doc with the document "licensed".
func issuerPeer(t *testing.T) *harness.Peer {
	t.Helper()
	body, err := proto.Marshal(&forav1.UsageReportResponse{Ver: helpers.ProtocolVersion, ReportId: "r-1"})
	if err != nil {
		t.Fatal(err)
	}
	issuer := harness.NewPeer(t, harness.Named("exchange"))
	issuer.Route(forav1connect.ExchangeServiceReportUsageProcedure,
		harness.Bytes(body).WithHeader("Content-Type", "application/proto"))
	issuer.Route("/doc", harness.Bytes([]byte("licensed")).WithHeader("Content-Type", "text/plain"))
	return issuer
}

// suppliedClient is a client that signs as the test agent, resolves every Exchange to
// endpoint and holds no WithRootCAs, with opts after its own options.
func suppliedClient(t *testing.T, endpoint string, opts ...foraconnect.ClientOption) *foraconnect.Client {
	t.Helper()
	resolver := foraconnect.WithEndpointResolver(foraconnect.FixedEndpoint{Endpoint: endpoint})
	return foraconnect.NewClient(undialledHome,
		newSigningFixture(t).agentOptions(append([]foraconnect.ClientOption{resolver}, opts...)...)...)
}

// reportTo sends client's usage report for the Exchange issuer, which routes to the
// endpoint the client resolves.
func reportTo(client *foraconnect.Client, issuer *harness.Peer) (*forav1.UsageReportResponse, error) {
	return client.ReportUsage(context.Background(), &forav1.UsageReport{
		Exchange:      issuer.Host,
		TransactionId: "txn-1",
	})
}

func TestReportUsage_DialsASuppliedPeerTransportAsGiven(t *testing.T) {
	issuer := issuerPeer(t)

	// The control: without the option the leg builds its own transport, which trusts the
	// system pool, so the handshake against the test CA fails and nothing is received.
	_, err := reportTo(suppliedClient(t, issuer.URL), issuer)
	issuer.Untrusted(t, err)

	resp, err := reportTo(suppliedClient(t, issuer.URL,
		foraconnect.WithPeerTransport(harness.OwnTransport(t, issuer.Target))), issuer)
	if err != nil {
		t.Fatalf("report through the supplied transport: %v", err)
	}
	seen := issuer.Only(t)
	if seen.Path != forav1connect.ExchangeServiceReportUsageProcedure {
		t.Errorf("the peer received a request for %s, want exactly the report", seen.Path)
	}
	if _, signed := seen.Header("Signature"); !signed {
		t.Error("the request the supplied transport carried is not signed")
	}
	if resp.GetReportId() != "r-1" {
		t.Errorf("report id = %q, want the peer's answer", resp.GetReportId())
	}
}

// A plaintext endpoint is refused before the supplied transport sees the signed call:
// the transport decides how a request is dialed, never whether a signature may travel
// over plaintext.
func TestReportUsage_RefusesPlaintextAboveASuppliedPeerTransport(t *testing.T) {
	issuer := issuerPeer(t)
	supplied := foraconnect.WithPeerTransport(harness.OwnTransport(t, issuer.Target))

	_, err := reportTo(suppliedClient(t, "http://"+issuer.Host, supplied), issuer)
	if cerr := callErrorFrom(t, err); cerr.Kind != foraconnect.CallUnreachable {
		t.Errorf("Kind = %v, want CallUnreachable: a refused scheme is a dial that did not happen", cerr.Kind)
	}
	_ = stack.Refused(t, err, "scheme_refused")
	if n := issuer.Connections(); n != 0 {
		t.Errorf("the peer accepted %d connections; a plaintext endpoint must never reach the transport", n)
	}

	// The control: the same client reaches the peer over https, so the refusal above is the
	// scheme and not a transport that cannot reach it.
	if _, err := reportTo(suppliedClient(t, issuer.URL, supplied), issuer); err != nil {
		t.Fatalf("report over https through the same transport: %v", err)
	}
	issuer.Reached(t, forav1connect.ExchangeServiceReportUsageProcedure, nil)
}

// The delivery fetch dials the same supplied transport. Its https check is the content
// fetcher's own, which resolvers' supplied-transport tests drive.
func TestFetch_DialsTheSuppliedPeerTransportToo(t *testing.T) {
	issuer := issuerPeer(t)
	target := issuer.URL + "/doc?agent_id=tp"
	unsupplied := foraconnect.NewClient(undialledHome, newSigningFixture(t).agentOptions()...)

	_, err := unsupplied.Fetch(context.Background(), target)
	issuer.Untrusted(t, err)

	client := foraconnect.NewClient(undialledHome, newSigningFixture(t).agentOptions(
		foraconnect.WithPeerTransport(harness.OwnTransport(t, issuer.Target)))...)
	content, err := client.Fetch(context.Background(), target)
	if err != nil || string(content.Body) != "licensed" {
		t.Fatalf("Fetch = %q, %v; want the peer's answer", content.Body, err)
	}
	if got := issuer.Only(t); got.Path+"?"+got.RawQuery != "/doc?agent_id=tp" {
		t.Errorf("the peer received %s?%s, want the one delivery URL", got.Path, got.RawQuery)
	}
}

// A supplied transport wins over WithGuardedBaseTransport and WithRootCAs on both legs:
// a client built with all three sends the usage report and the delivery fetch through
// the supplied transport. The roots are a pool that holds no certificate, so a leg the
// client built itself instead would refuse its request with trust's empty-pool error,
// before any dial, and the base is one that trusts no peer.
func TestPeerTransport_WinsOverTheBaseAndTheRoots(t *testing.T) {
	issuer := issuerPeer(t)
	client := suppliedClient(t, issuer.URL,
		foraconnect.WithGuardedBaseTransport(harness.GuardedBase(t)),
		foraconnect.WithRootCAs(x509.NewCertPool()),
		foraconnect.WithPeerTransport(harness.OwnTransport(t, issuer.Target)),
	)

	if _, err := reportTo(client, issuer); err != nil {
		t.Fatalf("report with all three options set: %v; want it sent through the supplied transport", err)
	}
	if _, err := client.Fetch(context.Background(), issuer.URL+"/doc?agent_id=tp"); err != nil {
		t.Fatalf("fetch with all three options set: %v; want it sent through the supplied transport", err)
	}
	want := []string{forav1connect.ExchangeServiceReportUsageProcedure, "/doc"}
	if got := issuer.Paths(); !slices.Equal(got, want) {
		t.Fatalf("the peer received %q, want %q", got, want)
	}
}
