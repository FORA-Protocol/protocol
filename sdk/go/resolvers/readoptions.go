package resolvers

import (
	"crypto/x509"
	"net/http"
	"time"
)

// ReadOptions configures a document reader. The zero value reads over https
// through the SDK's guarded client.
type ReadOptions struct {
	// Client dials the document. Nil builds NewGuardedClientWithRootCAs(RootCAs):
	// the dial-time SSRF guard refuses loopback, private and metadata addresses and
	// the scheme guard refuses anything but https. That client takes no proxy from
	// the environment. On a client the caller supplies, the address check and TLS
	// trust are the caller's (AGENTS.md, "SDK code"); the read still requires https.
	// ReadLicenseDocument follows at most five redirects, each over https, and the
	// manifest, key-directory and revocation-list reads follow none.
	Client *http.Client
	// RootCAs, when non-nil, is the only set of roots the default client verifies the
	// server's certificate chain against, in place of the system pool. It applies
	// only when Client is nil; an injected client is the caller's own and keeps its
	// trust.
	RootCAs *x509.CertPool
	// Now was the instant ReadWBADirectory judged a key directory's response
	// signatures at.
	//
	// Deprecated: no reader reads it. A key directory's response signature is not
	// checked, so a read has no instant to judge.
	Now time.Time
}

func (o ReadOptions) client() *http.Client { return clientOr(o.Client, o.RootCAs) }
