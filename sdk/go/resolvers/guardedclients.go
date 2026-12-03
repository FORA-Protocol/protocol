package resolvers

// The default client the resolver faces build when the caller injects none: the
// guarded client of every face that fetches a host another party named, the WBA
// directory reads included. It takes the face's RootCAs pool and builds its
// transport through internal/trust, so no proxy is honoured, a given pool is the
// only set of roots, and a pool that holds no certificate refuses every request.

import (
	"crypto/x509"
	"net/http"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/peerleg"
)

// guardedClient is NewGuardedClient with pool as the only roots a peer's certificate
// chain is verified against; a nil pool keeps the system pool. It is the client
// NewGuardedClient and NewGuardedClientWithRootCAs return, and the default client of
// the document readers (ReadOptions), the endpoint resolver and the
// registration-requirements reader (WellKnownOptions), the WBA key resolver
// (WBAKeyResolverOptions) and the WBA directory fetcher (WBADirectoryFetcherOptions),
// each of which passes its RootCAs field.
func guardedClient(pool *x509.CertPool) *http.Client {
	return redirectingClient(NewGuardedTransportWithRootCAs(nil, pool), schemeCheckRedirect)
}

// redirectingClient is the one constructor of each client the SDK builds that follows
// redirects, the guarded client and the well-known key resolver's plain default: base
// under hopCheck, each hop vetted by checkRedirect, bounded by the WBA read timeout.
// Building such a client here, rather than as a literal, is what keeps the scheme and
// Location checks on every one of them.
func redirectingClient(base http.RoundTripper, checkRedirect func(*http.Request, []*http.Request) error) *http.Client {
	return &http.Client{
		Timeout:       defaultWBAHTTPTimeout,
		Transport:     hopCheck{base: base},
		CheckRedirect: checkRedirect,
	}
}

// hopCheck is the transport redirectingClient puts over the base of each client the SDK
// builds that follows redirects. A request whose scheme is not http or https is refused
// with scheme_refused before base sees it, so the request URL meets the allowlist a
// redirect target meets (allowedScheme), where net/http would answer an untyped
// "unsupported protocol scheme"; a guarded base narrows it to https. A redirect answer
// whose Location does not parse is refused with malformed_url, its body closed: net/http
// refuses such an answer itself, before CheckRedirect and whether or not the client follows
// it, with an error that carries no token; this refuses it first, with the token, and
// parses the Location as net/http does (against the request's URL).
type hopCheck struct {
	base http.RoundTripper
}

func (c hopCheck) RoundTrip(req *http.Request) (*http.Response, error) {
	if !allowedScheme(req.URL.Scheme) {
		return nil, peerleg.SchemeRefusal(req.URL.Scheme)
	}
	resp, err := c.base.RoundTrip(req)
	if err != nil || !redirectStatus(resp.StatusCode) {
		return resp, err
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return resp, nil
	}
	if _, perr := req.URL.Parse(loc); perr != nil {
		_ = resp.Body.Close()
		return nil, malformedURL(perr)
	}
	return resp, nil
}

// redirectStatus reports whether status is one net/http follows: 301, 302, 303, 307 and 308.
// Any other 3xx is an answer, so its Location is not read.
func redirectStatus(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}
