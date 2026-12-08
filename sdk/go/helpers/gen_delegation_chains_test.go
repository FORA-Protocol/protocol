package helpers

import (
	"slices"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func buildDelegationChains(t *testing.T) []chainCase {
	t.Helper()
	f := newChainFixture(t)
	// The order here is the corpus order.
	return slices.Concat(
		f.depthCases(),
		f.jtiCases(),
		f.headerCases(),
		f.claimCases(),
		f.timeCases(),
		f.audienceCases(),
		f.trustCases(),
		f.linkageCases(),
		f.scopeCases(),
		f.restrictionCases(),
		f.rawSyntaxCases(),
		documentedChains(t),
	)
}

func TestGenerateDelegationChains(t *testing.T) {
	vectorio.Require(t, delegationChainsPath, chainFile{Note: chainFileNote, Cases: buildDelegationChains(t)})
}
