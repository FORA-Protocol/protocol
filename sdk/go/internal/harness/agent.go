package harness

import (
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// The agent the SDK tests sign as: the host that names it as a requester, the
// directory that publishes its key, the keyid it signs under when the test does not
// sign under a thumbprint, and its requester id.
// They come from sdk/parity/peer-network.json, which the other two harnesses read too.
var (
	AgentHost        = network.Agent.Host
	AgentDirectory   = "https://" + AgentHost
	AgentKeyID       = network.Agent.KeyID
	AgentRequesterID = network.Agent.RequesterID
)

// Agent is the fixture agent: the identity the SDK's clients send as.
type Agent struct {
	// Keys is the agent's key, Key(tb, "agent"). No corpus row may depend on its seed.
	Keys KeyPair
	// KeyID is the keyid the agent signs under.
	KeyID string
	// DirectoryURL is the origin of the directory that publishes the agent's key.
	DirectoryURL string
}

// TheAgent returns the fixture agent.
func TheAgent(tb testing.TB) Agent {
	tb.Helper()
	return Agent{Keys: Key(tb, "agent"), KeyID: AgentKeyID, DirectoryURL: AgentDirectory}
}

// Requester is the agent as a requester: its requester id, its host and the agent
// type. Each call returns a new message, so a test may change a field of its own.
func (Agent) Requester() *forav1.Requester { return Requester() }

// Requester is the fixture agent as a requester, for a caller that holds no testing.TB.
func Requester() *forav1.Requester {
	return &forav1.Requester{Id: AgentRequesterID, Domain: AgentHost, Type: forav1.RequesterType_REQUESTER_TYPE_AGENT}
}
