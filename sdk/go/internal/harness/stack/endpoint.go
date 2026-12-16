package stack

import (
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// EntitlementEndpoint is raw as the entitlement endpoint of the site on raw's own host:
// what helpers.IssuerEndpoint returns for a fora.json that names raw and nothing else.
// It fails tb when the SDK refuses raw.
func EntitlementEndpoint(tb testing.TB, raw string) helpers.EntitlementEndpoint {
	tb.Helper()
	_, publisher, err := helpers.ParseHTTPSURL(raw)
	if err != nil {
		tb.Fatalf("stack: entitlement endpoint %q: %v", raw, err)
	}
	e, err := helpers.IssuerEndpoint(publisher, &forav1.WellKnownManifest{EntitlementEndpoint: &raw})
	if err != nil {
		tb.Fatalf("stack: entitlement endpoint %q: %v", raw, err)
	}
	return e
}
