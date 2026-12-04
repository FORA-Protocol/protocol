package connectserver_test

// The signing transport stamps a fresh RFC 9421 nonce on every signature.
// Ed25519 is deterministic and created/expires have one-second resolution, so
// without the nonce two identical requests in the same second sign to the same
// bytes and the replay store refuses the second one. These tests pin that the
// nonce removes that collision and that replay protection still holds.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

var nonceParam = regexp.MustCompile(`;nonce="([^"]*)"`)

// rejectRecorder records the error the server face rejected each request with.
type rejectRecorder struct {
	mu   sync.Mutex
	errs []error
}

func (r *rejectRecorder) observe(_ *http.Request, err error) {
	r.mu.Lock()
	r.errs = append(r.errs, err)
	r.mu.Unlock()
}

func (r *rejectRecorder) last(t *testing.T) error {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.errs) == 0 {
		t.Fatal("no rejection was recorded")
	}
	return r.errs[len(r.errs)-1]
}

// send posts the request the peer recorded again, unchanged except for the header edit,
// through rt (the peer's own trusting connection when rt is nil), and returns the status.
func send(t *testing.T, peer *harness.Peer, rt harness.Sender, s harness.Request, edit func(http.Header)) int {
	t.Helper()
	req := s.Replay(t, peer.URL)
	if edit != nil {
		edit(req.Header)
	}
	if rt == nil {
		return peer.Do(t, req).Status
	}
	reply, err := harness.Send(rt, req)
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	return reply.Status
}

func TestSigningTransport_NonceMakesIdenticalRequestsUnique(t *testing.T) {
	agentKey, brokerKey := harness.Key(t, "nonce-agent"), harness.Key(t, "nonce-broker")
	agent, agentKeyID := stack.Signer(t, agentKey)
	broker, brokerKeyID := stack.Signer(t, brokerKey)
	agentPub, brokerPub := agentKey.Public, brokerKey.Public
	resolver := helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{agentKeyID: agentPub, brokerKeyID: brokerPub})
	rejects := &rejectRecorder{}
	srv := serveHandler(t, &echoExchange{}, resolver, newCountingReplayStore(),
		foraserver.WithMaxSignatureAge(5*time.Minute),
		foraserver.WithOnReject(rejects.observe))

	// One clock reading for every signature, so created and expires are the
	// same on both requests: the collision condition. The server checks
	// freshness against the wall clock, so the reading must be a real instant.
	now := harness.Wall()
	window := core.ClockWindow(func() time.Time { return now }, 5*time.Minute)
	client := foraconnect.NewClient(srv.URL, foraconnect.WithRootCAs(srv.Trust),
		foraconnect.WithSigner(agent), foraconnect.WithSignatureAgent(harness.AgentDirectory),
		foraconnect.WithSignWindow(window))

	for i := range 2 {
		if _, err := client.Discover(context.Background(), &forav1.ResourceQuery{}); err != nil {
			t.Fatalf("identical request %d refused: %v", i+1, err)
		}
	}
	sent := srv.Requests()
	if len(sent) != 2 {
		t.Fatalf("the server received %d requests, want the 2 just sent", len(sent))
	}
	first, second := sent[0], sent[1]

	nonce1 := nonceParam.FindStringSubmatch(first.Get("Signature-Input"))
	nonce2 := nonceParam.FindStringSubmatch(second.Get("Signature-Input"))
	if nonce1 == nil || nonce2 == nil {
		t.Fatalf("signature carries no nonce: %q", first.Get("Signature-Input"))
	}
	if raw, err := base64.RawURLEncoding.DecodeString(nonce1[1]); err != nil || len(raw) != 64 {
		t.Fatalf("nonce %q is not 64 bytes of base64url: %v", nonce1[1], err)
	}
	if nonce1[1] == nonce2[1] {
		t.Fatal("two signatures share a nonce")
	}
	if first.Get("Signature") == second.Get("Signature") {
		t.Fatal("two identical requests signed to the same bytes")
	}
	strip := func(s string) string { return nonceParam.ReplaceAllString(s, "") }
	if strip(first.Get("Signature-Input")) != strip(second.Get("Signature-Input")) {
		t.Fatalf(
			"only the nonce may differ:\n%s\n%s",
			first.Get("Signature-Input"),
			second.Get("Signature-Input"),
		)
	}

	t.Run("exact replay is rejected", func(t *testing.T) {
		if code := send(t, srv, nil, first, nil); code != http.StatusUnauthorized {
			t.Fatalf("status %d, want 401", code)
		}
		if err := rejects.last(t); !errors.Is(err, foraserver.ErrReplayed) {
			t.Fatalf("reject = %v, want ErrReplayed", err)
		}
	})

	t.Run("changed nonce fails verification", func(t *testing.T) {
		code := send(t, srv, nil, second, func(h http.Header) {
			h.Set(
				"Signature-Input",
				nonceParam.ReplaceAllString(h.Get("Signature-Input"), `;nonce="AAAAAAAAAAAAAAAAAAAAAA"`),
			)
		})
		if code != http.StatusUnauthorized {
			t.Fatalf("status %d, want 401", code)
		}
		if err := rejects.last(t); errors.Is(err, foraserver.ErrReplayed) {
			t.Fatal("rejected as a replay; the signature itself must fail")
		}
	})

	t.Run("removed nonce fails verification", func(t *testing.T) {
		code := send(t, srv, nil, second, func(h http.Header) {
			h.Set("Signature-Input", strip(h.Get("Signature-Input")))
		})
		if code != http.StatusUnauthorized {
			t.Fatalf("status %d, want 401", code)
		}
		if err := rejects.last(t); errors.Is(err, foraserver.ErrReplayed) {
			t.Fatal("rejected as a replay; the signature itself must fail")
		}
	})

	t.Run("accepted sig1 cannot be replayed under a fresh sig2", func(t *testing.T) {
		relay := core.NewSigningTransport(broker, harness.OwnTransport(t, srv.Target),
			core.WithWindow(window), core.WithAppendSigner(), core.WithSignatureAgent("https://broker.example"))
		if code := send(t, srv, relay, first, nil); code != http.StatusUnauthorized {
			t.Fatalf("status %d, want 401", code)
		}
		if err := rejects.last(t); !errors.Is(err, foraserver.ErrReplayed) {
			t.Fatalf("reject = %v, want ErrReplayed", err)
		}
	})

	t.Run("legacy signature without nonce is accepted", func(t *testing.T) {
		body := discoverBody(t)
		req, err := http.NewRequestWithContext(
			context.Background(),
			http.MethodPost,
			srv.URLFor(discoverProcedure),
			bytes.NewReader(body),
		)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		created, expires := window()
		if err := helpers.SignRequest(
			context.Background(),
			req,
			body,
			agent,
			helpers.SignOptions{Created: created, Expires: expires, SignatureAgent: harness.AgentDirectory},
		); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(req.Header.Get("Signature-Input"), "nonce") {
			t.Fatal("a helper call without a nonce must not emit one")
		}
		if reply := srv.Do(t, req); reply.Status != http.StatusOK {
			t.Fatalf("status %d, want 200", reply.Status)
		}
	})
}
