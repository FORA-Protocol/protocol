package resolvers_test

// The guarded client has no switch. SKIP_SSRF and ALLOW_INSECURE once turned its
// two checks off for a whole process; they are set here to prove nothing reads them
// any more. Every reserved address of the shared address corpus is refused by the
// address check, and a plaintext URL by the scheme check, each asserted by its own
// reason, and a loopback origin standing in for the target records that no connection
// was made. Nothing here needs a network: a refusal for the wrong reason fails offline.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/recorder"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// retiredSwitches are the environment variables that used to relax the guard.
var retiredSwitches = []string{"SKIP_SSRF", "ALLOW_INSECURE"}

// reservedAddresses returns every refused row of the shared address corpus.
func reservedAddresses(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "ssrf-address-vectors.json"))
	if err != nil {
		t.Fatalf("read the address corpus: %v", err)
	}
	var doc struct {
		Vectors []struct {
			Addr    string `json:"addr"`
			Outcome string `json:"outcome"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse the address corpus: %v", err)
	}
	var out []string
	for _, v := range doc.Vectors {
		if v.Outcome != "accepted" {
			out = append(out, v.Addr)
		}
	}
	if len(out) == 0 {
		t.Fatal("the address corpus has no reserved row; the replay would assert nothing")
	}
	return out
}

// reservedURL is the https URL of addr on port. An IPv6 literal is bracketed, and a
// zone in it is written the RFC 6874 way, its "%" escaped as "%25".
func reservedURL(addr, port string) string {
	if strings.Contains(addr, ":") {
		addr = "[" + strings.ReplaceAll(addr, "%", "%25") + "]"
	}
	return "https://" + addr + ":" + port + "/"
}

// get sends GET url through client and returns the error it fails with.
func get(t *testing.T, client *http.Client, url string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatalf("build request for %s: %v", url, err)
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("GET %s succeeded; the guard must refuse it", url)
	}
	return err
}

// refusedForAddress asserts that GET url is refused by the address check: the refusal
// names host, the target as the URL wrote it, and carries no scheme token.
func refusedForAddress(t *testing.T, client *http.Client, url, host string) {
	t.Helper()
	err := get(t, client, url)
	if want := fmt.Sprintf("refusing to dial %q (SSRF guard)", host); !strings.Contains(err.Error(), want) {
		t.Fatalf("GET %s: refusal = %v, want the address check's %s", url, err, want)
	}
	if reason := helpers.RefusalReason(err); reason != "" {
		t.Fatalf("GET %s: refusal carries the reason %q; the address check carries none", url, reason)
	}
}

// refusedForScheme asserts that GET url is refused by the scheme check, by its token.
func refusedForScheme(t *testing.T, client *http.Client, url string) {
	t.Helper()
	if reason := helpers.RefusalReason(get(t, client, url)); reason != "scheme_refused" {
		t.Fatalf("GET %s: refusal reason = %q, want scheme_refused", url, reason)
	}
}

func TestGuardedClient_TheRetiredSwitchesRelaxNothing(t *testing.T) {
	for _, name := range retiredSwitches {
		t.Setenv(name, "true")
	}
	origin := recorder.StartOrigin(t)
	port := origin.Port()
	// The deprecated name returns the same client, so it is held to the same refusals.
	for _, client := range []*http.Client{resolvers.NewGuardedClient(), resolvers.NewGuardedClientFromEnv()} {
		for _, addr := range reservedAddresses(t) {
			refusedForAddress(t, client, reservedURL(addr, port), addr)
		}
		// A plaintext URL for an address the address check also refuses: only the
		// scheme token tells the two checks apart.
		refusedForScheme(t, client, origin.URL+"/")
	}

	if n := origin.Accepted(); n != 0 {
		t.Errorf("the loopback origin accepted %d connections; a refused target is never dialed", n)
	}
}

// TestGuardedClientNoProxyTunnel: a proxy does not take a dial around the address pin.
// SSRFGuard drops a Proxy set on the transport it is given, and the transport it builds
// has none, so it never consults HTTP(S)_PROXY (which net/http reads once per process,
// so setting it in a test would depend on the order the tests run in). Through the
// guarded transport, a request for a reserved target with a proxy set on the base is
// refused for the target: a transport that kept the proxy would dial the proxy, and the
// refusal would name the proxy's address instead.
func TestGuardedClientNoProxyTunnel(t *testing.T) {
	proxy, err := url.Parse("http://127.0.0.1:3128")
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	base := &http.Transport{Proxy: http.ProxyURL(proxy)}
	if resolvers.SSRFGuard(base).Proxy != nil {
		t.Error("SSRFGuard kept the base transport's Proxy")
	}
	if resolvers.SSRFGuard(nil).Proxy != nil {
		t.Error("SSRFGuard(nil) built a transport with a Proxy")
	}
	if base.Proxy == nil {
		t.Error("SSRFGuard cleared the caller's own transport; it must work on a clone")
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://10.0.0.1/", http.NoBody)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	resp, err := (&http.Client{Transport: resolvers.NewGuardedTransport(base)}).Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), `refusing to dial "10.0.0.1"`) {
		t.Errorf("refusal = %v, want it to name the target 10.0.0.1 and not the proxy", err)
	}
}
