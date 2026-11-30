//go:build peernet

package connect_test

// Raw mode and strict decoding on the offer-derived leg, against a live Exchange on the
// peer network.

import (
	"context"
	"errors"
	"strings"
	"testing"

	connectrpc "connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// A raw body on a verb that routes on its request still routes on the body's own
// exchange, and one that names none is refused, since there is nowhere to send it.
func TestPeerRawBody_RoutesOnTheBodysExchange(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &groupExchange{}
	peer, _ := exchangePeer(t, sig, origin)
	domain := peer.Host
	client := signingClient(peer, sig)

	body, _ := proto.Marshal(&forav1.UsageReport{Exchange: domain, TransactionId: "txn-raw"})
	if _, err := client.ReportUsage(context.Background(), nil, foraconnect.WithRawBody(body)); err != nil {
		t.Fatalf("raw report: %v", err)
	}
	if got := origin.gotReport; got.GetTransactionId() != "txn-raw" || got.GetVer() != "" ||
		got.GetIdempotencyKey() != "" {
		t.Errorf("origin received %v, want the body as sent, nothing stamped", got)
	}

	nowhere, _ := proto.Marshal(&forav1.UsageReport{TransactionId: "txn-raw"})
	_, err := client.ReportUsage(context.Background(), nil, foraconnect.WithRawBody(nowhere))
	var cerr *foraconnect.CallError
	if !errors.As(err, &cerr) || cerr.Kind != foraconnect.CallNotSent {
		t.Fatalf("error = %v, want CallNotSent", err)
	}
}

// statusAccount answers an account status breaking a cross-field rule: a terms
// digest with no account handle to hang it on.
type statusAccount struct {
	forav1connect.UnimplementedExchangeServiceHandler
}

// Strict decoding applies the proto's cross-field rules to the answer.
func TestPeerStrictDecoding_RefusesACrossFieldViolation(t *testing.T) {
	sig := newSigningFixture(t)
	peer, _ := exchangePeer(t, sig, statusAccount{})
	domain := peer.Host
	req := &forav1.GetAccountStatusRequest{Exchange: domain}

	lenient := signingClient(peer, sig)
	if _, err := lenient.GetAccountStatus(context.Background(), req); err != nil {
		t.Fatalf("default decode refused the answer: %v", err)
	}
	strict := signingClient(peer, sig, foraconnect.WithStrictDecoding())
	_, err := strict.GetAccountStatus(context.Background(), req)
	var cerr *foraconnect.CallError
	if !errors.As(err, &cerr) || cerr.Kind != foraconnect.CallMalformed {
		t.Fatalf("error = %v, want CallMalformed", err)
	}
	if !strings.Contains(err.Error(), "billing_ref") {
		t.Errorf("error = %v, want the cross-field rule named", err)
	}
}

func (statusAccount) GetAccountStatus(
	context.Context, *connectrpc.Request[forav1.GetAccountStatusRequest],
) (*connectrpc.Response[forav1.GetAccountStatusResponse], error) {
	// A well-formed digest, so the cross-field rule is the only one broken.
	digest := "sha256:" + strings.Repeat("0", 64)
	return connectrpc.NewResponse(&forav1.GetAccountStatusResponse{
		Ver: helpers.ProtocolVersion, TermsDigest: &digest,
	}), nil
}
