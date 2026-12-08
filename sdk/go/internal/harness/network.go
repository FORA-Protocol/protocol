package harness

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

// peerNetwork is sdk/parity/peer-network.json, the names of the peer network written once
// for scripts/peer-suites.sh and the three SDK harnesses.
type peerNetwork struct {
	// Domain is the suffix of every host of the cast.
	Domain string `json:"domain"`
	// Agent names the fixture agent.
	Agent struct {
		Host        string `json:"host"`
		KeyID       string `json:"keyid"`
		RequesterID string `json:"requester_id"`
	} `json:"agent"`
}

// network is the file, read when the package loads. The file sits in the source tree beside
// the harness, which every test run has, so a missing or malformed file is a broken checkout.
var network = readNetwork()

func readNetwork() peerNetwork {
	_, here, _, ok := runtime.Caller(0)
	if !ok {
		panic("harness: cannot locate sdk/parity/peer-network.json")
	}
	const name = "peer-network.json"
	path := filepath.Join(filepath.Dir(here), "..", "..", "..", "parity", name)
	raw, err := fs.ReadFile(os.DirFS(filepath.Dir(path)), name)
	if err != nil {
		panic(fmt.Sprintf("harness: %v", err))
	}
	var n peerNetwork
	if err := json.Unmarshal(raw, &n); err != nil {
		panic(fmt.Sprintf("harness: %s: %v", path, err))
	}
	if n.Domain == "" || n.Agent.Host == "" || n.Agent.KeyID == "" || n.Agent.RequesterID == "" {
		panic(fmt.Sprintf("harness: %s names no domain, agent host, agent keyid or agent requester_id", path))
	}
	return n
}
