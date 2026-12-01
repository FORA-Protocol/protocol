package connect_test

// WithPeerTransport, the caller's own transport for the two legs that dial a peer
// another party named: a supplied transport is used exactly as given, and the https
// check stays above it. The transport is an in-memory recorder that answers; no
// socket is opened.

import (
	"context"
	"net/http"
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
	seen := rt.Seen()
	const want = "https://issuer.example/fora.v1.ExchangeService/ReportUsage"
	if len(seen) != 1 || seen[0].Request.URL.String() != want {
		t.Fatalf("supplied transport saw %d requests, want exactly one for %s", len(seen), want)
	}
	if seen[0].Request.Header.Get("Signature") == "" {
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
	callErrorFrom(t, err)
	if reason := helpers.RefusalReason(err); reason != "scheme_refused" {
		t.Fatalf("error = %v (%q), want the https check's scheme_refused", err, reason)
	}
	if seen := rt.Seen(); len(seen) != 0 {
		t.Errorf("supplied transport saw %d requests; a plaintext endpoint must never reach it", len(seen))
	}
}

// The delivery fetch takes the same transport, through the same option.
func TestFetch_DialsASuppliedPeerTransportAsGiven(t *testing.T) {
	rt := suppliedPeer("text/plain", "licensed")
	sig := newSigningFixture(t)
	const target = "https://edge.example/doc?agent_id=tp"

	got, err := agentClient(sig, foraconnect.WithPeerTransport(rt)).Fetch(context.Background(), target)
	if err != nil {
		t.Fatalf("fetch through the supplied transport: %v", err)
	}
	if seen := rt.Seen(); len(seen) != 1 || seen[0].Request.URL.String() != target {
		t.Fatalf("supplied transport saw %d requests, want exactly one for %s", len(seen), target)
	}
	if string(got.Body) != "licensed" {
		t.Errorf("body = %q, want the supplied transport's answer", got.Body)
	}
}

func TestFetch_RefusesPlaintextAboveASuppliedPeerTransport(t *testing.T) {
	rt := suppliedPeer("text/plain", "licensed")
	sig := newSigningFixture(t)

	_, err := agentClient(sig, foraconnect.WithPeerTransport(rt)).
		Fetch(context.Background(), "http://edge.example/doc?agent_id=tp")
	if reason := helpers.RefusalReason(err); reason != "scheme_refused" {
		t.Fatalf("error = %v (%q), want the https check's scheme_refused", err, reason)
	}
	if seen := rt.Seen(); len(seen) != 0 {
		t.Errorf("supplied transport saw %d requests; a plaintext URL must never reach it", len(seen))
	}
}
