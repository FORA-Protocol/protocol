package connectserver_test

// Contract tests for two verify-face semantics the platform pins (each was a
// platform-integration regression before being encoded here):
//
//  1. GATE PREDICATE — a /fora. request that carries NO Signature-Input is not
//     seam-rejected: it reaches the origin handler, which owns the typed
//     Unauthenticated fault (the reference-implementation ADR-019 ErrorDetail contract). Only a request
//     that presents a signature is verified at the seam.
//
//  2. REPLAY NONCE — the replay guard keys on the SIGNATURE (per verified
//     signature: keyid + signature bytes), never on the body digest. An
//     idempotent retry re-signs the same body with a fresh created window and
//     MUST pass the transport gate (the handler dedups per agent via
//     idempotency_key and returns the original result); replaying the exact
//     signed bytes MUST still be rejected.

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"

	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// TestServerVerify_DefaultGateRejectsUnsigned pins the DEFAULT: with no
// injected gate, every /fora. procedure is verified — an unsigned request is
// seam-rejected fail-closed and never reaches the origin.
func TestServerVerify_DefaultGateRejectsUnsigned(t *testing.T) {
	f := newServerFixture(t)
	srv := f.serve(t, newCountingReplayStore())

	reply := srv.Do(t, unsignedDiscover(t, srv.Target))

	if reply.Status != http.StatusUnauthorized {
		t.Fatalf("default gate: unsigned request status %d, want 401 (seam reject)", reply.Status)
	}
	if bytes.Contains(reply.Body, []byte("origin: unverified caller")) {
		t.Error("default gate must reject at the SEAM, not reach the origin")
	}
}

// unsignedDiscover builds an unsigned POST to the Discover procedure of target.
func unsignedDiscover(t *testing.T, target harness.Target) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		target.URLFor(discoverProcedure),
		bytes.NewReader(discoverBody(t)),
	)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	return req
}

// signedDiscover builds a signed POST to the Discover procedure over body with
// the given created/expires window.
func signedDiscover(t *testing.T, target harness.Target, f serverFixture, body []byte, w sigWindow) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		target.URLFor(discoverProcedure),
		bytes.NewReader(body),
	)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if err := helpers.SignRequest(
		context.Background(),
		req,
		body,
		f.signer,
		helpers.SignOptions{Created: w.created, Expires: w.expires, SignatureAgent: harness.AgentDirectory},
	); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	return req
}

// TestServerVerify_UnsignedRequestReachesHandler pins the injectable gate: with
// WithVerifyGate narrowed to signature-presenting requests, an unsigned /fora.
// request is NOT rejected at the seam — it reaches the origin, which owns the
// typed Unauthenticated fault and rejects before acting. The origin's marker in
// the error body proves the rejection came from the handler, not the seam's
// reject writer; the absence of business side effects (hits) proves fail-closed
// held.
func TestServerVerify_UnsignedRequestReachesHandler(t *testing.T) {
	f := newServerFixture(t)
	srv := serveHandler(t, f.origin, f.resolver, newCountingReplayStore(),
		foraserver.WithVerifyGate(func(r *http.Request) bool {
			return r.Header.Get("Signature-Input") != ""
		}))

	reply := srv.Do(t, unsignedDiscover(t, srv.Target))

	if reply.Status != http.StatusUnauthorized {
		t.Fatalf("unsigned request: status %d, want 401 (typed handler fault)", reply.Status)
	}
	if !bytes.Contains(reply.Body, []byte("origin: unverified caller")) {
		t.Errorf(
			"rejection must come from the ORIGIN handler (typed-fault contract), not the seam; body = %s",
			reply.Body,
		)
	}
	if f.origin.hitCount() != 0 {
		t.Errorf(
			"origin business side effects must be absent on the unauthenticated path; hits = %d",
			f.origin.hitCount(),
		)
	}
}

// TestServerVerify_ResignedIdempotentRetryPasses pins the replay-nonce
// semantics: the same body re-signed with a fresh window is a NEW signature and
// must pass the gate; replaying the exact signed bytes must be rejected.
func TestServerVerify_ResignedIdempotentRetryPasses(t *testing.T) {
	f := newServerFixture(t)
	store := newCountingReplayStore()
	srv := f.serve(t, store)

	body := discoverBody(t)
	// The server checks freshness against the wall clock, so the windows start there.
	now := harness.Wall().Unix()

	// First attempt.
	if reply := srv.Do(
		t,
		signedDiscover(t, srv.Target, f, body, sigWindow{now, now + 60}),
	); reply.Status != http.StatusOK {
		t.Fatalf("first signed request: status %d, want 200", reply.Status)
	}

	// Idempotent retry: SAME body, FRESH window → new signature bytes. Must pass.
	if reply := srv.Do(
		t,
		signedDiscover(t, srv.Target, f, body, sigWindow{now + 1, now + 61}),
	); reply.Status != http.StatusOK {
		t.Fatalf(
			"re-signed idempotent retry must pass the transport gate (handler owns dedup); status %d, want 200",
			reply.Status,
		)
	}

	// Exact replay of the first signed request: same signature bytes → rejected.
	if reply := srv.Do(
		t,
		signedDiscover(t, srv.Target, f, body, sigWindow{now, now + 60}),
	); reply.Status != http.StatusUnauthorized {
		t.Fatalf("exact signature replay must be rejected; status %d, want 401", reply.Status)
	}
}
