package resolvers

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/ascii"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peerleg"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/urlref"
)

// directoryBase normalizes a directory reference, a bare host (with an optional
// port) or an https origin, into an https://host base and its host key.
//
// A key directory is fetched over https alone, so any other scheme is refused with
// scheme_refused. That is enforced ONCE, on the parsed URL,
// rather than per syntactic form: a value may arrive with an authority
// ("data://x", "ftp://x") or as an opaque URI ("data:{…}"), and a guard that saw
// only one of those shapes would let the other through to fail later as a
// transport error — a different verdict class, which a composite resolver reads
// as "directory down" rather than "not a directory".
//
// The scheme that matters is data:, which the WBA directory draft §4.1 permits
// and which embeds a whole key directory in the header. FORA refuses it: key
// resolution rests on fetching the directory from a location the signer had to
// control, so a signer shipping its own directory inline is asserting its own
// keys. The draft does substitute a boundary there — a certificate chain (x5c
// validated to a CA via the AIA URI) — but this SDK implements no part of that,
// so accepting data: would authenticate nothing.
func directoryBase(ref string) (base, host string, err error) {
	withScheme, hadScheme := urlref.AssumeHTTPS(ref)
	if !hadScheme {
		if err := requireHostForm(ref); err != nil {
			return "", "", err
		}
		ref = withScheme
	}
	u, err := url.Parse(ref)
	if err != nil {
		// Framed, not passed through raw. A value that is not a URL at all used to
		// surface whatever url.Parse happened to complain about — for the spec's
		// dictionary form that is `invalid port ":application"`, which names a port
		// nobody wrote and hides that the value was never a directory reference.
		return "", "", malformedURL(fmt.Errorf("is not a directory reference: %w", err))
	}
	if !peerleg.Allows(u.Scheme) {
		return "", "", fmt.Errorf("a key directory is fetched over https only: %w", peerleg.SchemeRefusal(u.Scheme))
	}
	if err := checkDirectoryURL(u, ref); err != nil {
		return "", "", err
	}
	return "https://" + u.Host, u.Host, nil
}

// checkDirectoryURL refuses a parsed directory reference that names no host, carries
// credentials or a path, query or fragment, or has a Host no host-port split reproduces.
func checkDirectoryURL(u *url.URL, ref string) error {
	if u.Host == "" {
		return fmt.Errorf("no host in %q", ref)
	}
	// A reference that survives parsing can still carry a Host no host-port split
	// reproduces — "data:" prefixed becomes "https://data:", whose Host keeps a
	// dangling colon. Such values are not merely unreachable: this Host is the
	// cache key and the Host header for every later fetch, so admitting one puts
	// a malformed key in a shared map.
	// Credentials in a directory reference are meaningless — nothing here presents
	// them — and url.Parse drops them silently from Host, so accepting the value
	// would mean fetching a different URL than the caller wrote.
	if u.User != nil {
		return fmt.Errorf("directory reference carries credentials")
	}
	if err := wellFormedHost(u); err != nil {
		return err
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("a directory reference is an origin or a bare host, without a path, query or fragment")
	}
	return nil
}

// wellFormedHost reports whether u.Host is an addressable host[:port] rather than
// merely non-empty. url.Parse is deliberately lenient — it carries a trailing
// colon, an out-of-range port, or text no name resolver could ever look up
// through as a Host instead of failing — and this Host becomes the directory
// cache key and the Host header of every later fetch, so leniency here puts junk
// in a shared map.
//
// It runs on the PARSED url, which is what keeps one policy from reaching two
// verdicts depending on how the reference was spelled. The port range was
// previously checked only on the branch that has no "://", so "host:65536" was
// refused while "https://a.example:65536" sailed through to fail as an outage —
// the same split this check was written to remove for schemes.
//
// Three conditions. The name must be a registered name or an IP literal, which is
// what rejects the sf-dictionary form: "agent2=\"a.example\"" parses to exactly
// that Host, and quotes and equals signs are not host characters. Any port must
// fit 16 bits. And Host must be precisely what re-assembling the parsed name and
// port produces, which is what rejects a dangling colon.
func wellFormedHost(u *url.URL) error {
	name := u.Hostname()
	if name == "" {
		return fmt.Errorf("%q has no host", u.Host)
	}
	reassembled := name
	if strings.Contains(name, ":") {
		// Colons are legal in a host only inside an IPv6 literal, and Hostname()
		// strips the brackets that Host carries.
		if net.ParseIP(name) == nil {
			return fmt.Errorf("%q is not a host[:port]", u.Host)
		}
		reassembled = "[" + name + "]"
	} else if !isRegisteredName(name) {
		return fmt.Errorf("%q is not a host[:port]", u.Host)
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return fmt.Errorf("port %q is out of range", port)
		}
		reassembled += ":" + port
	}
	if u.Host != reassembled {
		return fmt.Errorf("%q is not a host[:port]", u.Host)
	}
	return nil
}

// isRegisteredName reports whether name holds only characters a host may carry.
//
// What it exists to reject is ASCII punctuation that cannot appear in a host
// because a URL parser would have treated it as a delimiter — quotes and equals
// signs above all, since those are what the sf-dictionary form
// (`agent2="a.example"`) is made of. Underscore is admitted: service records and
// container hostnames use it.
//
// Non-ASCII is admitted rather than required to arrive punycoded. An
// internationalized name like "bücher.example" is a perfectly ordinary host, and
// net/http converts it at dial time, so demanding "xn--bcher-kva.example" here
// would refuse a name that resolves — a restriction with no security argument
// behind it. Invalid UTF-8 is refused, because there is no name to convert.
func isRegisteredName(name string) bool {
	if !utf8.ValidString(name) {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '.', c == '_':
		case c >= utf8.RuneSelf: // an IDN label; punycoded at dial
		default:
			return false
		}
	}
	return true
}

// requireHostForm decides whether a reference carrying no "://" is a bare host
// (possibly with a port and a path) or an opaque scheme:payload URI. Only the
// former may have a scheme prefixed onto it; prefixing an opaque URI produces a
// pseudo-authority like "https://data:application/json" whose failure reads as a
// malformed host rather than a declined directory.
//
// url.Parse cannot tell the two apart on its own — "identity:8080" and "data:{…}"
// both come back as scheme:opaque — so the decision is made on the text before
// the first "/", which is the only part that could be a port. Getting this wrong
// in either direction is costly: too strict and compose stacks addressing
// "identity:8080" break, too loose and inline directories get through.
//
// The error is not prefixed with the reference: the caller in Resolve already
// echoes it, and repeating it produced a message naming the value twice.
func requireHostForm(ref string) error {
	u, err := url.Parse(ref)
	// Unparseable or no opaque part is not the shape this guard covers: a genuinely
	// malformed value still fails the host check downstream.
	opaque := ""
	if err == nil {
		opaque = u.Opaque
	}
	// "identity:8080/dir" parses to Opaque "8080/dir"; a path after the port is
	// legal on a bare host reference and must not be read as an opaque payload.
	//
	// Digits are the whole test, and the RANGE is deliberately not judged here:
	// "host:65536" is a host with a bad port, not an inline payload, and saying
	// otherwise would be the misdiagnosis this guard exists to end pointed the
	// other way. Letting it through to wellFormedHost is also what keeps the two
	// spellings converged — "https://a.example:65536" reaches the same verdict by
	// the same rule, rather than each branch keeping its own copy of the policy.
	if opaque == "" || startsWithPort(opaque) {
		return nil // host:port — the port's range is judged on the parsed URL
	}
	return fmt.Errorf("carries an inline %q URI; only fetchable https directories are accepted", u.Scheme)
}

// startsWithPort reports whether the text of opaque before its first "/" is all digits.
func startsWithPort(opaque string) bool {
	portText, _, _ := strings.Cut(opaque, "/")
	return ascii.IsDigits(portText)
}
