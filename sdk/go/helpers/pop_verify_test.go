package helpers_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/corpusrow"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// popHeaders writes a vector's request headers: the presented key and, when the
// vector carries them, the three signature headers.
func popHeaders(v popVector) http.Header {
	h := http.Header{}
	h.Set(helpers.AgentKeyHeader, v.PresentedKeyB64URL)
	for name, value := range map[string]string{
		helpers.SignatureAgentHeader: v.SignatureAgent, "Signature-Input": v.SignatureInput, "Signature": v.Signature,
	} {
		if value != "" {
			h.Set(name, value)
		}
	}
	return h
}

// TestVerifyAgentBinding_ReplaysSharedVectors replays every pop vector through the
// verify face and requires the recorded outcome, read through ReasonOf from the
// *RefusalError, and the recorded Accept-Signature, read from the *PoPError it wraps.
func TestVerifyAgentBinding_ReplaysSharedVectors(t *testing.T) {
	for _, v := range loadPopVectors(t) {
		t.Run(corpusrow.PopPointer(v.Name), func(t *testing.T) {
			got, err := helpers.VerifyAgentBinding(v.Method, v.URL, popHeaders(v), v.AgentID,
				helpers.PoPVerifyOptions{Now: time.Unix(v.NowUnix, 0)})
			if outcome := vectorio.Outcome(err, helpers.ReasonOf(err)); outcome != v.Outcome {
				t.Fatalf("outcome = %q, want %q (err=%v)", outcome, v.Outcome, err)
			}
			if err == nil {
				if got.SignatureAgent != "https://agent.example" || got.KeyID != v.AgentID {
					t.Errorf("verified = %+v", got)
				}
				return
			}
			var perr *helpers.PoPError
			if !errors.As(err, &perr) {
				t.Fatalf("err = %v, want a PoPError", err)
			}
			if perr.AcceptSignature != v.ExpectedAcceptSignature {
				t.Errorf("Accept-Signature = %q, want %q", perr.AcceptSignature, v.ExpectedAcceptSignature)
			}
		})
	}
}

// TestVerifyAgentBinding_RoundTripsTheSignerAndBindsTheURL signs a proof for a
// percent-encoded URL with any method, verifies it, and refuses it against another
// URL, another method and another agent.
func TestVerifyAgentBinding_RoundTripsTheSignerAndBindsTheURL(t *testing.T) {
	v := validPopVector(t)
	signer, pub := signerFor(t, v.SignerSeedHex, v.AgentID)
	url := "https://cdn.example/a%2Fb/doc?agent_id=" + v.AgentID
	created := time.Now().Unix()
	b, err := helpers.SignAgentBinding(context.Background(), signer, pub, helpers.PoPOptions{
		URL: url, Created: created, Expires: created + 60, Method: http.MethodHead,
		SignatureAgent: "https://agent.example", Nonce: v.Nonce,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	b.Apply(h)
	if _, err := helpers.VerifyAgentBinding(
		http.MethodHead,
		url,
		h,
		v.AgentID,
		helpers.PoPVerifyOptions{},
	); err != nil {
		t.Fatalf("the signer's own proof: %v", err)
	}
	for name, tc := range map[string]struct{ method, url, agent string }{
		"another URL":    {http.MethodHead, url + "&x=1", v.AgentID},
		"another method": {http.MethodGet, url, v.AgentID},
		"another agent":  {http.MethodHead, url, "someone-else"},
	} {
		if _, err := helpers.VerifyAgentBinding(
			tc.method,
			tc.url,
			h,
			tc.agent,
			helpers.PoPVerifyOptions{},
		); err == nil {
			t.Errorf("%s: a proof verified that should not", name)
		}
	}
}
