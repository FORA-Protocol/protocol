// Package urlref holds how the SDK reads a reference that may be a bare host or a URL:
// the scheme a reference naming none is read under, which port a scheme reaches when
// none is written, and the cause of a parse failure without the reference in it.
package urlref

import (
	"errors"
	"net/url"
	"strings"
)

// HTTPSPort is the port https reaches when none is written.
const HTTPSPort = "443"

// DefaultPort reports whether port is the one scheme reaches when none is written, in
// any letter case of scheme. An unknown scheme has no default.
func DefaultPort(scheme, port string) bool {
	switch strings.ToLower(scheme) {
	case "https":
		return port == HTTPSPort
	case "http":
		return port == "80"
	default:
		return false
	}
}

// AssumeHTTPS returns ref as a URL: a ref naming no scheme is read as https. hadScheme
// reports whether ref named one. A value with no "://" is a URL to one parser and a
// path or an opaque URI to another, so every check of one reference reads it here.
func AssumeHTTPS(ref string) (withScheme string, hadScheme bool) {
	if strings.Contains(ref, "://") {
		return ref, true
	}
	return "https://" + ref, false
}

// Cause is a url.Parse failure without the *url.Error around it, which quotes the
// reference it was given and so echoes a credential the caller redacted.
func Cause(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}
