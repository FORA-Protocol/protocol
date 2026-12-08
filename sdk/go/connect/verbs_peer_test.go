package connect_test

// What the offer-derived leg does with an Exchange whose manifest names an endpoint on
// another host, observed on the peer network.

import (
	"context"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// A manifest advertising an unrelated host is refused before anything is sent: the case
// anchoring exists for. The report reached the manifest, and the manifest alone, so the
// refusal is the anchoring rule and not an Exchange that could not be read.
//
// The advertised name is a foreign hostname rather than another peer of the cast:
// anchoring compares hostnames, and every peer of a run is served under the same name,
// so two peers are the same host by the rule under test (see crossHost).
func TestReportUsage_RefusesAnEndpointOnAnotherHostWithoutSending(t *testing.T) {
	cross := crossHost(t)

	err := reportUsage(context.Background(), t,
		&forav1.UsageReport{Exchange: cross.Host, TransactionId: "txn-1"}, foraconnect.WithRootCAs(cross.Trust))

	wantCallError(t, err, foraconnect.CallNotSent)
	cross.Reached(t, helpers.WellKnownPath, err)
	if paths := cross.Paths(); len(paths) != 1 {
		t.Errorf("the peer received %v, want the manifest read alone", paths)
	}
}
