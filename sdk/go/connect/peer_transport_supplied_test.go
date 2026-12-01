package connect_test

// WithPeerTransport, the caller's own transport for the two legs that dial a peer
// another party named: a supplied transport is used exactly as given, and the https
// check stays above it. The transport is an in-memory recorder that answers; no
// socket is opened.

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/recorder"
)

// suppliedPeer is the recorder a test supplies: it answers every request with a 200
// carrying body as contentType.
func suppliedPeer(contentType, body string) *recorder.Transport {
	header := http.Header{"Content-Type": []string{contentType}}
	return &recorder.Transport{Answer: recorder.Reply(http.StatusOK, header, body)}
}

// reportThrough sends a usage report for issuer.example, whose endpoint is endpoint,
// through a client whose offer-derived leg dials rt.
func reportThrough(t *testing.T, rt http.RoundTripper, endpoint string) (*forav1.UsageReportResponse, error) {
	t.Helper()
	sig := newSigningFixture(t)
	client := homeClient(sig,
		foraconnect.WithEndpointResolver(fixedEndpoint{endpoint: endpoint}),
		foraconnect.WithPeerTransport(rt),
	)
	return client.ReportUsage(context.Background(), &forav1.UsageReport{
		Exchange:      "issuer.example",
		TransactionId: "txn-1",
	})
}

// reportAnswer is a usage report's answer as the Connect protobuf codec carries it.
func reportAnswer(t *testing.T) *recorder.Transport {
	t.Helper()
	body, err := proto.Marshal(&forav1.UsageReportResponse{Ver: helpers.ProtocolVersion, ReportId: "r-1"})
	if err != nil {
		t.Fatal(err)
	}
	return suppliedPeer("application/proto", string(body))
}

func TestReportUsage_DialsASuppliedPeerTransportAsGiven(t *testing.T) {
	rt := reportAnswer(t)

	resp, err := reportThrough(t, rt, "https://issuer.example")
	if err != nil {
		t.Fatalf("report through the supplied transport: %v", err)
	}
	const want = "https://issuer.example/fora.v1.ExchangeService/ReportUsage"
	if got := rt.URLs(); !slices.Equal(got, []string{want}) {
		t.Fatalf("supplied transport saw %q, want exactly %q", got, want)
	}
	if rt.Last().Request.Header.Get("Signature") == "" {
		t.Error("the request the supplied transport saw carries no signature")
	}
	if resp.GetReportId() != "r-1" {
		t.Errorf("report id = %q, want the supplied transport's answer", resp.GetReportId())
	}
}

// A plaintext endpoint is refused before the supplied transport sees the signed call:
// the transport decides how a request is dialed, never whether a signature may travel
// over plaintext.
func TestReportUsage_RefusesPlaintextAboveASuppliedPeerTransport(t *testing.T) {
	rt := reportAnswer(t)

	_, err := reportThrough(t, rt, "http://issuer.example")
	if cerr := callErrorFrom(t, err); cerr.Kind != foraconnect.CallUnreachable {
		t.Errorf("Kind = %v, want CallUnreachable: a refused scheme is a dial that did not happen", cerr.Kind)
	}
	if reason := helpers.RefusalReason(err); reason != "scheme_refused" {
		t.Fatalf("error = %v (%q), want the https check's scheme_refused", err, reason)
	}
	if got := rt.URLs(); len(got) != 0 {
		t.Errorf("supplied transport saw %q; a plaintext endpoint must never reach it", got)
	}
}

// The delivery fetch dials the same supplied transport. Its https check is the content
// fetcher's own, which resolvers' supplied-transport tests drive.
func TestFetch_DialsTheSuppliedPeerTransportToo(t *testing.T) {
	rt := suppliedPeer("text/plain", "licensed")
	client := agentClient(newSigningFixture(t), foraconnect.WithPeerTransport(rt))

	content, err := client.Fetch(context.Background(), "https://edge.example/doc?agent_id=tp")
	if err != nil || string(content.Body) != "licensed" {
		t.Fatalf("Fetch = %q, %v; want the supplied transport's answer", content.Body, err)
	}
	if got := rt.URLs(); !slices.Equal(got, []string{"https://edge.example/doc?agent_id=tp"}) {
		t.Errorf("supplied transport saw %q, want the one delivery URL", got)
	}
}
