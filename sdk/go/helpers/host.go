package helpers

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/hostredact"
)

// Host is a party's identity host under the protocol's one host comparison
// rule, the Request recipient rule. The only way to make one is to parse it,
// with ParseHost or HostFromOrigin, and parsing applies the rule once: the
// value is validated as sent, then lowercased, with an absent port counted as
// 443. Two hosts name the same party exactly when they are equal with ==. The
// zero Host names no party.
//
// The rule never folds a value into shape: an internationalized name is valid
// only as its ASCII A-label, and a trailing dot is invalid, because a fold
// applied before the check can turn a homograph into another party's identity.
type Host struct {
	name string
	port uint16
}

const httpsPort = 443

// ParseHost reads a bare host with an optional port, as the wire's host fields
// carry it: the shape BareDomainPattern states, at most MaxBareDomainLen long,
// checked as sent. It refuses a scheme, a path, a query, a fragment, userinfo,
// a trailing dot, any non-ASCII character, port 0 and a port over 65535, with a
// refusal for invalid_host that wraps ErrInvalidHost.
func ParseHost(s string) (Host, error) {
	if !IsBareDomain(s) {
		return Host{}, invalidHost(fmt.Errorf("%w: %q is not a bare host as sent", ErrInvalidHost, hostredact.Userinfo(s)))
	}
	name, port := s, uint64(httpsPort)
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		// The shape rule admits one colon, followed by a port of 1 to 65535.
		name = s[:i]
		port, _ = strconv.ParseUint(s[i+1:], 10, 16)
	}
	return Host{name: strings.ToLower(name), port: uint16(port)}, nil
}

// HostFromOrigin reads the host of an https origin, such as a Signature-Agent
// member or an endpoint's origin: "https://", then a host that ParseHost
// accepts, and nothing else. It refuses another scheme, userinfo, a path other
// than "/", a query and a fragment, with a refusal for invalid_host that wraps
// ErrInvalidHost.
func HostFromOrigin(s string) (Host, error) {
	u, err := url.Parse(s)
	switch {
	case err != nil, strings.Contains(s, "#"):
		return Host{}, invalidHost(fmt.Errorf("%w: %q is not an https origin", ErrInvalidHost, hostredact.Userinfo(s)))
	case u.Scheme != "https" || u.User != nil:
		return Host{}, invalidHost(fmt.Errorf("%w: %q is not an https origin", ErrInvalidHost, hostredact.Userinfo(s)))
	case (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery:
		return Host{}, invalidHost(fmt.Errorf("%w: %q carries more than an origin", ErrInvalidHost, hostredact.Userinfo(s)))
	}
	return ParseHost(u.Host)
}

// IsZero reports whether h is the zero Host, which names no party.
func (h Host) IsZero() bool { return h.name == "" }

// String renders h as a bare host: the lowercase name, with the port only when
// it is not 443. It is the form a JWT claim or a wire field carries.
func (h Host) String() string {
	if h.IsZero() || h.port == httpsPort {
		return h.name
	}
	return h.name + ":" + strconv.Itoa(int(h.port))
}

// sameHost compares two values that arrive as strings under the one host rule:
// both must parse, and the hosts must be equal.
func sameHost(a, b string) bool {
	ha, errA := ParseHost(a)
	hb, errB := ParseHost(b)
	return errA == nil && errB == nil && ha == hb
}
