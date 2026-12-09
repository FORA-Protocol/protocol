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
// with ParseHost, HostFromOrigin or ParseHTTPSURL, or to decode its text, which
// UnmarshalText parses with ParseHost, and parsing applies the rule once: the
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

// ParseHTTPSURL reads an https URL and the Host it names: "https://", a host that
// ParseHost accepts, then any path and query. It refuses a value that does not
// parse, another scheme, an opaque form, userinfo and a fragment (an empty one
// included), with a refusal for invalid_host that wraps ErrInvalidHost. Every URL the
// profile 1.1 helpers read goes through it: the content URL, an entitlement_endpoint,
// an enroll_uri and a manage_uri, a revocation_url, and an origin (HostFromOrigin,
// which SignerHost reads a Signature-Agent with). Each caller adds its own rules on the
// returned URL, such as no path for an origin or no port for a revocation_url.
func ParseHTTPSURL(raw string) (*url.URL, Host, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || strings.Contains(raw, "#") {
		return nil, Host{}, invalidHost(fmt.Errorf("%w: %q is not an https URL", ErrInvalidHost, hostredact.Userinfo(raw)))
	}
	h, err := ParseHost(u.Host)
	if err != nil {
		return nil, Host{}, err
	}
	return u, h, nil
}

// HostFromOrigin reads the host of an https origin, such as a Signature-Agent
// member or an endpoint's origin: "https://", then a host that ParseHost
// accepts, and nothing else. It refuses what ParseHTTPSURL refuses, a path other
// than "/" and a query, with a refusal for invalid_host that wraps
// ErrInvalidHost.
func HostFromOrigin(s string) (Host, error) {
	u, h, err := ParseHTTPSURL(s)
	if err != nil {
		return Host{}, err
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery {
		return Host{}, invalidHost(fmt.Errorf("%w: %q carries more than an origin", ErrInvalidHost, hostredact.Userinfo(s)))
	}
	return h, nil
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

// Origin renders h as the https origin it names: "https://" followed by String, the
// value HostFromOrigin reads back as h. The zero Host names no origin, and renders "".
func (h Host) Origin() string {
	if h.IsZero() {
		return ""
	}
	return "https://" + h.String()
}

// MarshalText renders h as String does, so a record that an encoder writes as text,
// such as encoding/json, keeps the host. The zero Host renders as the empty text.
func (h Host) MarshalText() ([]byte, error) { return []byte(h.String()), nil }

// UnmarshalText reads text through ParseHost, so a decoded Host passed the host rule
// as one that is parsed does, and a value ParseHost refuses is refused with its error.
// The empty text is the zero Host, which MarshalText renders it as.
func (h *Host) UnmarshalText(text []byte) error {
	if len(text) == 0 {
		*h = Host{}
		return nil
	}
	parsed, err := ParseHost(string(text))
	if err != nil {
		return err
	}
	*h = parsed
	return nil
}

// sameHost compares two values that arrive as strings under the one host rule:
// both must parse, and the hosts must be equal.
func sameHost(a, b string) bool {
	ha, errA := ParseHost(a)
	hb, errB := ParseHost(b)
	return errA == nil && errB == nil && ha == hb
}
