package resolvers

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
)

// ssrfBlockedPrefixes returns the reserved / non-public address set the SSRF guard
// rejects, built on each call and held in no package variable, so no code, a test of
// this package included, can empty or rewrite the table the guard reads. It replaces
// the net.IP.IsPrivate/IsLinkLocalUnicast heuristic, which misses CGNAT
// (100.64.0.0/10), 0.0.0.0/8, the TEST-NETs, benchmarking, protocol-assignment, and
// other reserved ranges that are still IsGlobalUnicast()==true. IPv4-mapped and NAT64
// forms are unwrapped separately (see ssrfBlocked) so an IPv6 literal cannot smuggle a
// private v4 past a v6-form-only check.
func ssrfBlockedPrefixes() []netip.Prefix {
	cidrs := []string{
		// IPv4
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
		// IPv6
		"::/96", "::1/128", "100::/64", "2001:db8::/32", "2001::/23",
		"fc00::/7", "fe80::/10", "ff00::/8",
		// 6to4 (embeds a v4 in bits 16-48; block the block wholesale — RFC 3056)
		"2002::/16",
		// NAT64 (also unwrapped in ssrfBlocked so the embedded v4 is re-checked)
		"64:ff9b::/96", "64:ff9b:1::/48",
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c).Masked())
	}
	return out
}

// ssrfBlocked reports whether addr is non-public. It first strips any IPv6 zone
// (netip.Prefix.Contains is false for a zoned address, so a zoned literal like
// fe80::1%eth0 would otherwise skip every prefix — a guard bypass) and unwraps
// v4-mapped (::ffff:a.b.c.d) and NAT64 (64:ff9b::a.b.c.d) forms, re-checking the
// embedded v4, so an IPv6 literal embedding a private v4 cannot slip past a
// v6-only test.
func ssrfBlocked(addr netip.Addr) bool {
	addr = addr.WithZone("").Unmap() // drop scope id, then v4-mapped ::ffff:a.b.c.d -> a.b.c.d
	if addr.Is6() {
		if v4, ok := nat64EmbeddedV4(addr); ok && ssrfBlocked(v4) {
			return true
		}
	}
	for _, p := range ssrfBlockedPrefixes() {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// nat64EmbeddedV4 extracts the trailing 32 bits of a 64:ff9b::/96 (well-known
// NAT64 prefix, RFC 6052) address as an IPv4 address so its reserved-ness can be
// re-checked. Only the /96 well-known prefix is handled — the /48 local-use
// prefix is caught directly by the prefix table.
func nat64EmbeddedV4(addr netip.Addr) (netip.Addr, bool) {
	nat64 := netip.MustParsePrefix("64:ff9b::/96")
	if !nat64.Contains(addr) {
		return netip.Addr{}, false
	}
	b := addr.As16()
	return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
}

// allowedScheme is the deny-by-default URL-scheme allowlist for the guarded
// transport: only http/https may be dialed, on the initial request AND every
// redirect target. A scheme denylist is unwinnable (ftp, ftps, telnet, gopher,
// file, data, dict, …), so the policy is an allowlist. Case-insensitive per
// RFC 3986. Shared, corpus-tested across the three SDKs.
func allowedScheme(scheme string) bool {
	switch strings.ToLower(scheme) {
	case "http", "https":
		return true
	default:
		return false
	}
}

// maxWBARedirects bounds redirect following: a client follows at most this many hops
// and refuses the next. The Go CheckRedirect, httpx's max_redirects and the TypeScript
// redirect step honor this SAME cap, and the shared redirect corpus pins it in all three.
const maxWBARedirects = 5

// redirectChainRefused is the shared redirect-depth policy: a chain of hops
// redirects is refused iff it EXCEEDS maxWBARedirects (deny-by-default parity).
// Called with len(via) (the requests already made when a redirect is offered), so
// the client follows the first maxWBARedirects hops and refuses the next, and no
// language inherits its HTTP library's looser default (~20 hops).
func redirectChainRefused(hops int) bool { return hops > maxWBARedirects }

// anyAddrBlocked reports whether ANY address in addrs is reserved / non-public.
// It is the multi-address fail-closed rule the three SDKs share: a host that
// resolves to a MIXED public/reserved set is refused OUTRIGHT, so a rebinding or
// round-robin DNS answer cannot land a later connect on the reserved member. The
// corpus emitter self-checks against this predicate so the Go dialer and the
// cross-language vectors agree on the whole-set verdict.
func anyAddrBlocked(addrs []netip.Addr) bool {
	for _, a := range addrs {
		if ssrfBlocked(a) {
			return true
		}
	}
	return false
}

// SSRFGuard returns base with an SSRF-guarded dialer installed: it resolves every
// candidate address for the target host, refuses OUTRIGHT if ANY of them is a
// reserved / non-public address (anyAddrBlocked — fail-closed on a mixed set),
// and otherwise dials PINNED to a checked address literal. No re-resolution
// happens at connect, so a rebinding DNS cannot steer the connect onto a reserved
// address after the check. It is the INJECTABLE form of the WBA default client's
// dial-seam guard — drop it into any *http.Client so a fetch of a caller-supplied
// host cannot reach an internal target.
//
// base==nil yields a fresh, minimal transport; a non-nil base is cloned so the
// caller's other transport settings are kept. In BOTH cases the guard forces
// Proxy=nil and clears any custom TLS dialer: each would route the dial around
// the address check, so each is mutually exclusive with the pin by construction.
// Pair it with SSRFCheckRedirect on the *http.Client to also vet redirect schemes
// and bound redirect depth.
//
// A caller's TLSClientConfig — client certificates, a pinned root set — is kept
// and still applies; only the dialer itself is dropped.
func SSRFGuard(base *http.Transport) *http.Transport {
	if base == nil {
		base = &http.Transport{}
	} else {
		base = base.Clone()
	}
	// A proxied CONNECT would tunnel past the dial-time address check (the dialer
	// would resolve+check the PROXY, not the destination). Force it off so the
	// guard always vets the real target.
	base.Proxy = nil
	// net/http prefers a transport's OWN TLS dialer over DialContext whenever the
	// scheme is https — which is every FORA leg — so a base carrying one would
	// take the dial through the caller's dialer and the pin below would never run.
	// The control would be silently absent rather than weaker, so both the current
	// and the legacy field are cleared. Dial needs no such treatment: DialContext
	// supersedes it whenever it is set, and it is set below.
	base.DialTLSContext = nil
	clearLegacyTLSDialer(base)
	base.DialContext = guardedDialContext
	return base
}

// clearLegacyTLSDialer clears base's DialTLS field. The field is deprecated, and
// net/http still calls it when DialTLSContext is nil, so the guard has to clear it
// without using it: it is written by name. A Transport with no such field would make
// this panic rather than leave a dialer installed.
func clearLegacyTLSDialer(base *http.Transport) {
	reflect.ValueOf(base).Elem().FieldByName("DialTLS").SetZero()
}

// guardedDialContext is the http.Transport.DialContext that closes the SSRF and
// DNS-rebinding windows: it resolves the target host, refuses if ANY resolved
// address is reserved (fail-closed on a mixed set), then dials PINNED to a checked
// address literal so the connection lands on a vetted peer and no second lookup
// can steer it. TLS SNI is unaffected — http.Transport sets the server name from
// the request URL, not from the dialed address.
func guardedDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addrs, err := ssrfResolveChecked(ctx, host)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	var dialErr error
	for _, a := range addrs {
		conn, cerr := d.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
		if cerr == nil {
			return conn, nil
		}
		dialErr = cerr
	}
	return nil, dialErr
}

// ssrfResolveChecked resolves host and returns its candidate addresses ONLY if
// every one is public; otherwise it returns the GENERIC addressRefusal. A bare IP
// literal is checked directly (no lookup). The error deliberately neither echoes the
// resolved address nor distinguishes an unresolvable host from a resolved-reserved
// one, so it cannot serve as a pre-auth DNS oracle against internal networks.
func ssrfResolveChecked(ctx context.Context, host string) ([]netip.Addr, error) {
	refuse := addressRefusal(host)
	if addr, perr := netip.ParseAddr(host); perr == nil {
		if ssrfBlocked(addr) {
			return nil, refuse
		}
		return []netip.Addr{addr}, nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 || anyAddrBlocked(addrs) {
		return nil, refuse
	}
	return addrs, nil
}

// SSRFCheckRedirect is an http.Client.CheckRedirect with the guarded client's redirect
// policy and the http/https allowlist (allowedScheme): the hop past the shared cap, and a
// target carrying credentials, refused with redirect_refused, then a scheme out of http(s),
// or a step down from https to http, with scheme_refused. Address re-vetting is automatic
// over an SSRFGuard-wrapped transport.
func SSRFCheckRedirect(req *http.Request, via []*http.Request) error {
	return checkRedirectHop(req, via, allowedScheme)
}
