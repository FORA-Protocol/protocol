package stack_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

func TestRefusedPassesForTheReasonAndFailsForAnyOther(t *testing.T) {
	err := fmt.Errorf("wrapped: %w", &helpers.RefusalError{Reason: "expired", Err: errors.New("late")})
	if msg := harness.FailureOf(t, func(tb testing.TB) { _ = stack.Refused(tb, err, "expired") }); msg != "" {
		t.Fatalf("Refused failed for the matching reason: %s", msg)
	}
	if msg := harness.FailureOf(t, func(tb testing.TB) { _ = stack.Refused(tb, err, "missing_sig") }); msg == "" {
		t.Fatal("Refused passed for a different reason")
	}
	if msg := harness.FailureOf(t, func(tb testing.TB) { _ = stack.Refused(tb, nil, "expired") }); msg == "" {
		t.Fatal("Refused passed for no error")
	}
	plain := errors.New("plain")
	if msg := harness.FailureOf(t, func(tb testing.TB) { _ = stack.Refused(tb, plain, "expired") }); msg == "" {
		t.Fatal("Refused passed for an error that is no refusal")
	}
}

// TestRefusedHoldsASignatureAgentTokenToItsError: a refusal for a Signature-Agent rule's
// token passes only when it carries that rule's exported error and no other that the
// error does not wrap. An ignored member's error wraps the form error, so it passes for
// its own token; a token of no Signature-Agent rule is held to no error.
func TestRefusedHoldsASignatureAgentTokenToItsError(t *testing.T) {
	const notOrigin = "signature_agent_not_origin"
	errs := stack.SignatureAgentErrors()
	if len(errs) != 5 || !errors.Is(errs[notOrigin], helpers.ErrSignatureAgentNotOrigin) {
		t.Fatalf("SignatureAgentErrors = %v, want the five errors under their tokens", errs)
	}
	for name, tc := range map[string]struct {
		err    error
		reason string
		passes bool
	}{
		"the rule's own error": {fmt.Errorf("refused: %w", helpers.ErrSignatureAgentNotOrigin), notOrigin, true},
		"an ignored member, which wraps the form error": {
			helpers.ErrSignatureAgentIgnored, "signature_agent_ignored", true,
		},
		"the token without the rule's error": {
			&helpers.RefusalError{Reason: notOrigin, Err: errors.New("not an origin")}, notOrigin, false,
		},
		"the rule's error beside another rule's": {
			fmt.Errorf("%w: %w", helpers.ErrSignatureAgentNotOrigin, helpers.ErrSignatureAgentNotKeyDirectory),
			notOrigin, false,
		},
		"a token of no Signature-Agent rule": {
			&helpers.RefusalError{Reason: "expired", Err: helpers.ErrSignatureAgentNotOrigin}, "expired", true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			msg := harness.FailureOf(t, func(tb testing.TB) { _ = stack.Refused(tb, tc.err, tc.reason) })
			if passed := msg == ""; passed != tc.passes {
				t.Errorf("Refused passed = %v, want %v (failure: %q)", passed, tc.passes, msg)
			}
		})
	}
}

func TestSignerSignsUnderTheThumbprintOfItsKey(t *testing.T) {
	key := harness.Key(t, "stack-signer")
	signer, keyID := stack.Signer(t, key)
	want, err := helpers.Thumbprint(key.Public)
	if err != nil {
		t.Fatal(err)
	}
	if keyID != want || signer.KeyID() != want {
		t.Fatalf("keyid = %q, signer keyid = %q, want the thumbprint %q", keyID, signer.KeyID(), want)
	}
	if got := stack.AgentSigner(t).KeyID(); got != harness.AgentKeyID {
		t.Fatalf("the agent signs under %q, want %q", got, harness.AgentKeyID)
	}
}

func TestClientReachesThePeerSignedAsTheAgent(t *testing.T) {
	peer := harness.NewPeer(t)
	_, err := stack.NewClient(t, peer).Discover(t.Context(), &forav1.ResourceQuery{Exchange: peer.Host})
	peer.Reached(t, forav1connect.ExchangeServiceDiscoverResourcesProcedure, err)
	req := peer.Only(t)
	if _, ok := req.Header("signature"); !ok {
		t.Fatalf("the request carries no signature: %v", req.Headers)
	}
	if got, _ := req.Header("signature-agent"); got == "" {
		t.Fatalf("the request carries no Signature-Agent: %v", req.Headers)
	}
}

func TestExchangeAdvertisesItselfAndCountsTheFetches(t *testing.T) {
	ex := stack.NewExchange(t)
	ex.ManifestMembers(func() map[string]any { return map[string]any{"x": 1} })
	var doc map[string]any
	for range 2 {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ex.URLFor(helpers.WellKnownPath), http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(ex.Target.Do(t, req).Body, &doc); err != nil {
			t.Fatal(err)
		}
	}
	if got := ex.ManifestHits(); got != 2 {
		t.Fatalf("manifest hits = %d, want 2", got)
	}
	if doc["endpoint"] != ex.URL || doc["x"] != float64(1) || doc["role"] != "ROLE_EXCHANGE" {
		t.Fatalf("manifest = %v, want the Exchange's own endpoint, its role and the extra member", doc)
	}
}
