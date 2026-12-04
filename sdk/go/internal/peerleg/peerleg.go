// Package peerleg builds the round-tripper of a leg that dials an address another party
// named and carries a signature or a proof of possession: the connect client's
// offer-derived RPC legs and the content fetch. It holds the https check those legs keep
// above any transport, and the scheme_refused refusal that check reports, so both legs and
// the guarded transport refuse a scheme with one error.
//
// The guarded transport itself is the resolvers package's; New takes its constructor as a
// parameter, as trust.Leg does, so this package does not import resolvers.
package peerleg

import (
	"crypto/x509"
	"fmt"
	"net/http"
	"strings"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/trust"
)

// ReasonSchemeRefused is the token of the scheme refusal (sdk/parity/reasons.json).
const ReasonSchemeRefused = "scheme_refused"

// New returns the round-tripper of a peer leg. When supplied is non-nil it is the
// caller's own transport, used as given under the https check (RequireHTTPS); base and
// pool are then unused. A nil pointer in the interface, such as a nil *http.Transport, is
// non-nil and used as given, as http.Client uses one. Otherwise it is guard over base with
// pool as its trust parameter (trust.Leg), which is the transport the SDK builds.
func New(
	supplied http.RoundTripper,
	base *http.Transport,
	pool *x509.CertPool,
	guard func(*http.Transport) http.RoundTripper,
) http.RoundTripper {
	if supplied != nil {
		return RequireHTTPS(supplied)
	}
	return trust.Leg(base, pool, guard)
}

// RequireHTTPS wraps base with the https check alone: a request whose scheme is not https
// is refused with SchemeRefusal before base sees it.
func RequireHTTPS(base http.RoundTripper) http.RoundTripper {
	return &requireHTTPS{base: base}
}

type requireHTTPS struct {
	base http.RoundTripper
}

func (r *requireHTTPS) RoundTrip(req *http.Request) (*http.Response, error) {
	if !Allows(req.URL.Scheme) {
		return nil, SchemeRefusal(req.URL.Scheme)
	}
	return r.base.RoundTrip(req)
}

// Allows is the scheme decision: https, in any letter case (RFC 3986), and nothing else.
// A scheme denylist is unwinnable (http, ftp, ftps, telnet, gopher, file, data, dict, ...).
func Allows(scheme string) bool {
	return strings.EqualFold(scheme, "https")
}

// SchemeRefusal is the one refusal of a scheme a check does not allow, token
// scheme_refused. The https check (Allows) refuses anything but https above a supplied
// transport, in the guarded transport and on a guarded client's redirect target. The
// clients that dial http and https (resolvers.SSRFCheckRedirect and the well-known key
// resolver's client) refuse a request or redirect target outside http and https, and a
// redirect that steps down from https to http. Its message is the same in each place, and
// does not call it the SSRF guard's: above a supplied transport no guard runs.
func SchemeRefusal(scheme string) error {
	return &helpers.RefusalError{
		Reason: ReasonSchemeRefused,
		Err:    fmt.Errorf("refusing to dial disallowed scheme %q", scheme),
	}
}
