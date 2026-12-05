package resolvers

import (
	"crypto/x509"
	"fmt"
	"net/http"
	"time"
)

// ReadOptions configures a document reader. The zero value reads over https
// through the SDK's guarded client.
type ReadOptions struct {
	// Client dials the document. Nil builds NewGuardedClientWithRootCAs(RootCAs):
	// the dial-time SSRF guard refuses loopback, private and metadata addresses and
	// the scheme guard refuses anything but https. That client takes no proxy from
	// the environment. A client the caller supplies is used as given and is the
	// caller's responsibility (AGENTS.md, "SDK code").
	Client *http.Client
	// RootCAs, when non-nil, is the only set of roots the default client verifies the
	// server's certificate chain against, in place of the system pool. It applies
	// only when Client is nil; an injected client is the caller's own and keeps its
	// trust.
	RootCAs *x509.CertPool
	// Scheme is the scheme of a URL a reader builds from a domain. Only "" and
	// "https", in any letter case, are accepted; any other value fails the read with
	// ErrDirectoryUnavailable, wrapping the scheme refusal (helpers.RefusalReason reports
	// scheme_refused), before anything is dialed.
	//
	// Deprecated: a URL a reader builds is always https, so leave Scheme empty.
	// Scheme is removed in 2.0.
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

// builtURL is https://domain + path, or the refusal of a Scheme that is not https.
func (o ReadOptions) builtURL(op, domain, path string) (string, error) {
	if err := refuseSchemeOption(o.Scheme); err != nil {
		return "", fmt.Errorf("%w: %s: %w", ErrDirectoryUnavailable, op, err)
	}
	return "https://" + domain + path, nil
}
