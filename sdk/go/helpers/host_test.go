package helpers_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// TestHost_comparesParties pins the one host comparison rule on the Host type:
// every value in the table parses; the spellings of one party give Hosts that
// are equal with == and render as the same bare host, and a subdomain, another
// port or port 80 names another party.
func TestHost_comparesParties(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
		want string
	}{
		{"PayWall.Example", "paywall.example", true, "paywall.example"},
		{"paywall.example:443", "paywall.example", true, "paywall.example"},
		{"PAYWALL.EXAMPLE:443", "paywall.example", true, "paywall.example"},
		{"xn--bcher-kva.example", "XN--BCHER-KVA.example", true, "xn--bcher-kva.example"},
		{"exchange.example:8443", "Exchange.Example:8443", true, "exchange.example:8443"},
		{"paywall.example:8443", "paywall.example", false, "paywall.example:8443"},
		{"news.paywall.example", "paywall.example", false, "news.paywall.example"},
		{"paywall.example", "paywall.example.com", false, "paywall.example"},
		{"exchange.example:8443", "exchange.example:8444", false, "exchange.example:8443"},
		{"exchange.example:80", "exchange.example", false, "exchange.example:80"},
	} {
		a, errA := helpers.ParseHost(c.a)
		b, errB := helpers.ParseHost(c.b)
		if errA != nil || errB != nil {
			t.Fatalf("ParseHost(%q), ParseHost(%q): %v, %v; want both to parse", c.a, c.b, errA, errB)
		}
		if (a == b) != c.same || a.String() != c.want {
			t.Errorf("%q and %q: equal %v, String %q; want equal %v, %q", c.a, c.b, a == b, a.String(), c.same, c.want)
		}
	}
}

// TestParseHost_refuses: a value that is not a bare host as sent is refused
// for invalid_host, never folded into one, and the zero Host comes back.
func TestParseHost_refuses(t *testing.T) {
	for _, s := range []string{
		"", "paywall.example.", "bücher.example", "https://paywall.example", "paywall.example/path",
		"paywall.example?q", "paywall.example#f", "user@paywall.example", "paywall.example:0",
		"paywall.example:65536", "paywall.example:", "-paywall.example", "paywall_example", "[::1]",
		"Kelvin.example",
	} {
		t.Run(s, func(t *testing.T) {
			h, err := helpers.ParseHost(s)
			_ = stack.Refused(t, err, "invalid_host")
			if !errors.Is(err, helpers.ErrInvalidHost) || !h.IsZero() {
				t.Errorf("ParseHost(%q) = %v, %v; want ErrInvalidHost and the zero Host", s, h, err)
			}
		})
	}
}

// TestHostFromOrigin reads the host of an https origin and refuses anything
// more or other than one for invalid_host. Origin renders the Host back as the
// origin HostFromOrigin reads as it, and the zero Host as none.
func TestHostFromOrigin(t *testing.T) {
	for _, c := range []struct {
		origin, want, rendered string
	}{
		{"https://Broker-One.Example", "broker-one.example", "https://broker-one.example"},
		{"https://broker-one.example:443", "broker-one.example", "https://broker-one.example"},
		{"https://broker-one.example:8443", "broker-one.example:8443", "https://broker-one.example:8443"},
		{"https://broker-one.example/", "broker-one.example", "https://broker-one.example"},
	} {
		h, err := helpers.HostFromOrigin(c.origin)
		if err != nil || h.String() != c.want || h.Origin() != c.rendered {
			t.Errorf("HostFromOrigin(%q) = %q (origin %q), %v; want %q (origin %q)",
				c.origin, h, h.Origin(), err, c.want, c.rendered)
		}
		if back, err := helpers.HostFromOrigin(h.Origin()); err != nil || back != h {
			t.Errorf("HostFromOrigin(%q) = %v, %v; want %v", h.Origin(), back, err, h)
		}
	}
	if got := (helpers.Host{}).Origin(); got != "" {
		t.Errorf("the zero Host's origin = %q, want none", got)
	}
	for _, s := range []string{
		"http://broker-one.example", "broker-one.example", "https://user@broker-one.example",
		"https://broker-one.example/dir", "https://broker-one.example?q", "https://broker-one.example?",
		"https://broker-one.example#", "https://broker-one.example.", "https://bücher.example",
		"https:broker-one.example",
	} {
		t.Run(s, func(t *testing.T) {
			h, err := helpers.HostFromOrigin(s)
			_ = stack.Refused(t, err, "invalid_host")
			if !h.IsZero() {
				t.Errorf("HostFromOrigin(%q) = %v; want the zero Host", s, h)
			}
		})
	}
}

// TestParseHTTPSURL reads the Host of an https URL with any path and query, and
// refuses another scheme, an opaque form, userinfo, a fragment and a host the one
// rule refuses, for invalid_host.
func TestParseHTTPSURL(t *testing.T) {
	for _, c := range []struct {
		raw, want, path string
	}{
		{"https://Paywall.Example/fora/v1?x=1", "paywall.example", "/fora/v1"},
		{"https://paywall.example:443", "paywall.example", ""},
		{"https://paywall.example:8443/a", "paywall.example:8443", "/a"},
	} {
		u, h, err := helpers.ParseHTTPSURL(c.raw)
		if err != nil || h.String() != c.want || u.Path != c.path {
			t.Errorf("ParseHTTPSURL(%q) = %v, %q, %v; want %q, path %q", c.raw, u, h, err, c.want, c.path)
		}
	}
	for _, s := range []string{
		"http://paywall.example/a", "https:paywall.example", "https://user@paywall.example/a",
		"https://paywall.example/a#f", "https://paywall.example/a#", "https://paywall.example./a",
		"https://bücher.example/a", "https:///a", "paywall.example/a", "%",
	} {
		t.Run(s, func(t *testing.T) {
			u, h, err := helpers.ParseHTTPSURL(s)
			_ = stack.Refused(t, err, "invalid_host")
			if u != nil || !h.IsZero() {
				t.Errorf("ParseHTTPSURL(%q) = %v, %v; want nothing", s, u, h)
			}
		})
	}
}

// TestHost_textEncoding: a Host written as JSON is its bare host, and reads back as
// the same Host, the zero Host included; a text that ParseHost refuses is refused
// for invalid_host when it is read.
func TestHost_textEncoding(t *testing.T) {
	type record struct{ Issuer, Publisher, None helpers.Host }
	issuer, _ := helpers.ParseHost("Issuer.Example:8443")
	publisher, _ := helpers.ParseHost("paywall.example")
	data, err := json.Marshal(record{Issuer: issuer, Publisher: publisher})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"Issuer":"issuer.example:8443","Publisher":"paywall.example","None":""}`; string(data) != want {
		t.Errorf("JSON = %s, want %s", data, want)
	}
	var back record
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back.Issuer != issuer || back.Publisher != publisher || !back.None.IsZero() {
		t.Errorf("read back %+v, want the hosts written", back)
	}
	err = json.Unmarshal([]byte(`{"Issuer":"https://issuer.example"}`), &back)
	_ = stack.Refused(t, err, "invalid_host")
	if !errors.Is(err, helpers.ErrInvalidHost) {
		t.Errorf("error = %v, want ErrInvalidHost", err)
	}
}
