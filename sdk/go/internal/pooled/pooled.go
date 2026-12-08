// Package pooled holds the connection settings of the transports the SDK builds for
// itself: the values net/http gives http.DefaultTransport, written out so that they are
// read from no global. It names no dialer and imports neither net nor crypto/tls, so
// core, which sets no dialer or trust of its own, can start from it; the I/O tier adds
// its own dialer and trust.
package pooled

import (
	"net/http"
	"time"
)

// Transport returns a new transport with those settings. Proxy is nil, so no proxy is
// honoured.
func Transport() *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}
