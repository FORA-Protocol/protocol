package resolvers

import (
	"crypto/x509"
	"net/http"
	"time"
)

// ReadOptions configures a document reader. The zero value reads over https
// through the SDK's guarded client.
type ReadOptions struct {
	// Client dials the document. Nil builds the client NewGuardedClientFromEnv
	// builds, with RootCAs as its roots when set: the dial-time SSRF guard refuses
	// loopback, private and metadata addresses and the scheme guard refuses
	// anything but https, relaxed only by the SKIP_SSRF and ALLOW_INSECURE flags.
	// That client takes no proxy from the environment.
	Client *http.Client
	// RootCAs, when non-nil, is the only set of roots the default client verifies the
	// server's certificate chain against, in place of the system pool. It applies
	// only when Client is nil; an injected client is the caller's own and keeps its
	// trust.
	RootCAs *x509.CertPool
	// Scheme is used when a reader builds the URL from a domain. "" means https.
	Scheme string
	// Now is the instant a key directory's response signatures are judged at; the
	// zero value is the wall clock at the read. Only ReadWBADirectory reads it, so a
	// ReadOptions built once and reused leaves it zero.
	Now time.Time
}

func (o ReadOptions) client() *http.Client {
	if o.Client != nil {
		return o.Client
	}
	return guardedClient(o.RootCAs)
}

func (o ReadOptions) now() time.Time {
	if !o.Now.IsZero() {
		return o.Now
	}
	return time.Now()
}

func (o ReadOptions) scheme() string {
	if o.Scheme != "" {
		return o.Scheme
	}
	return "https"
}
