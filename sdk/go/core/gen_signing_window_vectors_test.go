package core_test

// Signing-window golden-vector emitter.
//
// A signature's lifetime is a cross-language contract: every signature a signing
// transport emits has expires - created equal to the window's TTL, created is the
// clock's current second and never ahead of it, and a TTL that is not positive or is
// longer than helpers.MaxSignatureLifetime is refused before anything is sent. That
// holds at any request rate. Each row of testdata/signing-window-vectors.json names a
// window kind, its TTL and a sequence of clock readings, one signed request per
// reading, and records what the real Go signing transport stamped on each request, or
// the refusal. Python and TypeScript replay every row through their own signing
// transport with the same injected clock. A "default" row is signed by a transport
// built with no window option: Go injects the clock with core.WithClock, Python with
// SigningTransportOptions(now=...), and TypeScript moves Date.now with fake timers.
//
// Every expected value is DERIVED by sending the request through
// core.NewSigningTransport and reading created and expires back off the
// Signature-Input header the base transport received. checkSigningWindowVector then
// asserts the bound on what was derived, independently of the committed file, so a Go
// regression fails here rather than being written into the corpus.
//
// It only compares (it asserts the committed file matches a fresh emit); a mismatch leaves
// a .got file beside the corpus (vectorio.Check). TEST INFRASTRUCTURE.

import (
	"errors"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

var signingWindowVectorsPath = filepath.Join("testdata", "signing-window-vectors.json")

// refusedSignatureLifetime is the reason token of a window the signer refuses. Go
// returns helpers.ErrSignatureLifetime, Python raises SignatureLifetimeError and
// TypeScript throws a WebBotAuthError with reason "signature_lifetime".
const refusedSignatureLifetime = "signature_lifetime"

// windowExpectation is what one signed request carried: created and expires, both empty
// when the transport refused and sent nothing (the row's outcome says so).
type windowExpectation struct {
	Created int64 `json:"created,omitempty"`
	Expires int64 `json:"expires,omitempty"`
}

// signingWindowVector is one row: a window kind ("clock", "monotonic", or "default",
// the window a transport built with no window option signs with), the TTL in seconds,
// the clock readings in unix milliseconds, and one expectation per reading.
type signingWindowVector struct {
	Name   string `json:"name"`
	Window string `json:"window"`
	// Outcome is "accepted" when the transport signs every request of the row, or
	// "refused:signature_lifetime" when it refuses every one: a TTL that is not positive, or
	// longer than the limit, refuses the window itself, so no request of the row differs.
	Outcome  string              `json:"outcome"`
	TTLSec   int64               `json:"ttl_sec"`
	ClockMS  []int64             `json:"clock_ms"`
	Expected []windowExpectation `json:"expected"`
}

// signingWindowScenario is a row before its expectations are derived.
type signingWindowScenario struct {
	name    string
	window  string
	ttlSec  int64
	clockMS []int64
}

const windowT0 = int64(1_700_000_000_000) // unix ms

// steady returns n readings starting at start, step milliseconds apart.
func steady(start, step int64, n int) []int64 {
	out := make([]int64, n)
	for i := range out {
		out[i] = start + int64(i)*step
	}
	return out
}

// repeat returns n copies of ms.
func repeat(ms int64, n int) []int64 { return steady(ms, 0, n) }

func concat(parts ...[]int64) []int64 {
	var out []int64
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// The clock steps back 40 s in the middle of a same-second burst, then forward again.
var windowStepsBack = concat(repeat(windowT0, 20), repeat(windowT0-40_000, 5), []int64{windowT0 + 1_000})

// A hundred requests spread over one second, 10 ms apart: one created second.
var windowOneSecond = steady(windowT0, 10, 100)

// kindScenarios are the rows every injected window kind carries: bursts, a clock that
// steps back, and TTLs at, over and under the limit.
func kindScenarios(kind string) []signingWindowScenario {
	limit := int64(helpers.MaxSignatureLifetime.Seconds())
	return []signingWindowScenario{
		{kind + "_hundred_in_one_second", kind, 30, windowOneSecond},
		{kind + "_clock_steps_back", kind, 30, windowStepsBack},
		{kind + "_ttl_at_the_limit", kind, limit, repeat(windowT0, 50)},
		{kind + "_ttl_one_second_over_the_limit", kind, limit + 1, steady(windowT0, 1_000, 3)},
		{kind + "_ttl_zero", kind, 0, repeat(windowT0, 2)},
	}
}

func signingWindowScenarios() []signingWindowScenario {
	limit := int64(helpers.MaxSignatureLifetime.Seconds())
	out := []signingWindowScenario{
		// Ten requests per second for a minute through the window that used to grow:
		// the old one-second-per-request shift grew the last window of this row by
		// about nine minutes.
		{"monotonic_ten_per_second_for_a_minute", "monotonic", 30, steady(windowT0, 100, 600)},
		{"clock_ten_per_second_for_ten_seconds", "clock", 30, steady(windowT0, 100, 100)},
	}
	out = append(out, kindScenarios("monotonic")...)
	out = append(out, kindScenarios("clock")...)
	return append(out,
		signingWindowScenario{"default_hundred_in_one_second", "default", limit, windowOneSecond},
		signingWindowScenario{"default_clock_steps_back", "default", limit, windowStepsBack},
	)
}

// steppedClock is a test clock that the test moves by hand.
type steppedClock struct{ at time.Time }

func (c *steppedClock) now() time.Time { return c.at }

// windowOption returns the option that gives a row's transport its window over now. A
// "default" row gets no window, only the clock, so it signs through the window the
// transport builds for itself.
func windowOption(t *testing.T, kind string, now func() time.Time, ttlSec int64) core.SigningOption {
	t.Helper()
	ttl := time.Duration(ttlSec) * time.Second
	switch kind {
	case "clock":
		return core.WithWindow(core.ClockWindow(now, ttl))
	case "monotonic":
		return core.WithWindow(core.MonotonicWindow(now, ttl))
	case "default":
		if ttlSec != int64(helpers.MaxSignatureLifetime.Seconds()) {
			t.Fatalf("a default row records the default TTL, %v; got %ds", helpers.MaxSignatureLifetime, ttlSec)
		}
		return core.WithClock(now)
	}
	t.Fatalf("unknown window kind %q", kind)
	return nil
}

var createdExpiresRe = regexp.MustCompile(`;created=(\d+);expires=(\d+)`)

// signOnce sends one bodied request through tr to peer and returns what the peer
// received: created and expires, or the refusal token when the transport refused and
// sent nothing.
func signOnce(t *testing.T, tr harness.Sender, peer *harness.Peer) (exp windowExpectation, reason string) {
	t.Helper()
	before := len(peer.Requests())
	err := sendBodied(t, tr, peer, discoverPath)
	if err != nil {
		if !errors.Is(err, helpers.ErrSignatureLifetime) {
			t.Fatalf("RoundTrip: %v; want success or helpers.ErrSignatureLifetime", err)
		}
		if got := len(peer.Requests()); got != before {
			t.Fatal("a refused signature still reached the peer")
		}
		return windowExpectation{}, helpers.RefusalReason(err)
	}
	if got := len(peer.Requests()); got != before+1 {
		t.Fatalf("the peer received %d requests of the one sent", got-before)
	}
	input := lastSent(t, peer).Get("Signature-Input")
	m := createdExpiresRe.FindStringSubmatch(input)
	if m == nil {
		t.Fatalf("Signature-Input carries no created/expires pair: %q", input)
	}
	created, _ := strconv.ParseInt(m[1], 10, 64)
	expires, _ := strconv.ParseInt(m[2], 10, 64)
	return windowExpectation{Created: created, Expires: expires}, ""
}

func buildSigningWindowVectors(t *testing.T) []signingWindowVector {
	t.Helper()
	signer := testSigner(t)
	peer := harness.NewPeer(t)
	out := make([]signingWindowVector, 0, len(signingWindowScenarios()))
	for _, s := range signingWindowScenarios() {
		clk := &steppedClock{}
		tr := newTransport(t, peer, signer, core.WithSignatureAgent(testDir),
			windowOption(t, s.window, clk.now, s.ttlSec))
		v := signingWindowVector{Name: s.name, Window: s.window, TTLSec: s.ttlSec, ClockMS: s.clockMS}
		for i, ms := range s.clockMS {
			clk.at = time.UnixMilli(ms)
			exp, reason := signOnce(t, tr, peer)
			if i == 0 {
				v.Outcome = vectorio.Outcome(reason)
			} else if got := vectorio.Outcome(reason); got != v.Outcome {
				t.Fatalf("%s: request %d is %s, the first was %s", s.name, i, got, v.Outcome)
			}
			v.Expected = append(v.Expected, exp)
		}
		out = append(out, v)
	}
	return out
}

// checkSigningWindowVector asserts the bound on a derived row: a TTL in (0, limit]
// signs every request at the clock's second with a lifetime of exactly the TTL, and
// any other TTL refuses every request.
func checkSigningWindowVector(t *testing.T, v signingWindowVector) {
	t.Helper()
	limit := int64(helpers.MaxSignatureLifetime.Seconds())
	for i, got := range v.Expected {
		second := v.ClockMS[i] / 1000
		want := windowExpectation{Created: second, Expires: second + v.TTLSec}
		wantOutcome := vectorio.Accepted
		if v.TTLSec <= 0 || v.TTLSec > limit {
			want, wantOutcome = windowExpectation{}, vectorio.Outcome(refusedSignatureLifetime)
		}
		if v.Outcome != wantOutcome {
			t.Errorf("%s: outcome %s, want %s", v.Name, v.Outcome, wantOutcome)
			return
		}
		if got != want {
			t.Errorf("%s request %d at %d ms: got %+v; want %+v", v.Name, i, v.ClockMS[i], got, want)
			return
		}
	}
}

// TestGenerateSigningWindowVectors emits the signing-window corpus. It only compares; a
// mismatch leaves a .got file beside the corpus (vectorio.Check).
func TestGenerateSigningWindowVectors(t *testing.T) {
	vectors := buildSigningWindowVectors(t)
	for _, v := range vectors {
		checkSigningWindowVector(t, v)
	}
	if t.Failed() {
		return
	}
	doc := map[string]any{
		"note": "One signed request per clock reading, through the signing transport. " +
			"expires - created is the TTL and created is the clock's second, at any " +
			"request rate; a TTL that is not positive or exceeds " +
			"max_signature_lifetime_sec is refused and nothing is sent.",
		"max_signature_lifetime_sec": int64(helpers.MaxSignatureLifetime.Seconds()),
		"vectors":                    vectors,
	}
	vectorio.Require(t, signingWindowVectorsPath, doc)
}

// TestSigningWindow_NoClockReadsTheRealClock covers the one default-path case the
// corpus cannot: a transport built with neither WithWindow nor WithClock reads
// the wall clock. On that forward-moving clock it checks that every signature lives exactly
// helpers.MaxSignatureLifetime and is stamped within the clock's readings around it.
// A clock that steps back is covered by the corpus's default rows, which inject the
// clock with WithClock.
func TestSigningWindow_NoClockReadsTheRealClock(t *testing.T) {
	t.Parallel()
	peer := harness.NewPeer(t)
	tr := newTransport(t, peer, testSigner(t), core.WithSignatureAgent(testDir))
	limit := int64(helpers.MaxSignatureLifetime.Seconds())
	before := harness.Wall().Unix()
	for i := range 200 {
		got, _ := signOnce(t, tr, peer)
		if after := harness.Wall().Unix(); got.Expires-got.Created != limit || got.Created < before || got.Created > after {
			t.Fatalf("request %d: %+v; want a %ds lifetime created within [%d, %d]", i, got, limit, before, after)
		}
	}
}
