package connect_test

import (
	"testing"

	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// The failure taxonomy, and the branches of it a caller is told to act on.
//
// The two vocabularies are separate types over separate tiers, bridged in one
// place. Nothing enforced that the tokens they share stay the same word, and the
// classifications a caller is told to branch on had no test at all — which is how
// a transient failure could have been reported as a permanent verdict without
// anything going red.

// The shared tokens must stay identical across the two tiers. A caller that logs
// a reason and greps for it should not have to know which tier produced it, and
// the bridge between them maps the classes 1:1 with nothing else holding the
// words together.
func TestFailureTokens_AgreeAcrossTheTwoTiers(t *testing.T) {
	pairs := []struct {
		call  foraconnect.CallErrorKind
		fetch resolvers.FetchFailure
	}{
		{foraconnect.CallRefused, resolvers.FetchRefused},
		{foraconnect.CallUnreachable, resolvers.FetchUnreachable},
		{foraconnect.CallTooLarge, resolvers.FetchTooLarge},
		{foraconnect.CallNotSignable, resolvers.FetchNotSignable},
		{foraconnect.CallMalformed, resolvers.FetchMalformed},
	}
	for _, p := range pairs {
		if got, want := p.call.String(), p.fetch.String(); got != want {
			t.Errorf("token drift: CallErrorKind %q vs FetchFailure %q", got, want)
		}
	}
	// The value outside either set renders the same way too, so an unmapped
	// classification never prints a bare integer.
	if got := foraconnect.CallErrorKind(99).String(); got != "unknown" {
		t.Errorf("unnamed kind = %q, want \"unknown\"", got)
	}
	if got := resolvers.FetchFailure(99).String(); got != "unknown" {
		t.Errorf("unnamed failure = %q, want \"unknown\"", got)
	}
}
