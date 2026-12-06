package helpers_test

import (
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func TestSignURL_roundTrip(t *testing.T) {
	priv, pub := harness.Key(t, "helpers/TestSignURL_roundTrip/1").Pair()
	exp := time.Unix(1700000300, 0)
	su, err := helpers.SignURLEd25519(priv, "ex.v1", "https://cdn.example/a?doc=1", "", exp)
	if err != nil {
		t.Fatal(err)
	}
	v, err := helpers.VerifyURLEd25519(su.URL, pub, time.Unix(1700000100, 0))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if v.KeyID != "ex.v1" || !v.Expiry.Equal(exp) || v.Bound() {
		t.Errorf("verified = %+v", v)
	}
	if len(su.Hash) != 32 {
		t.Errorf("hash len = %d", len(su.Hash))
	}
}

func TestSignURL_agentBoundPoP(t *testing.T) {
	priv, pub := harness.Key(t, "helpers/TestSignURL_agentBoundPoP/1").Pair()
	_, agentPub := harness.Key(t, "helpers/TestSignURL_agentBoundPoP/2").Pair()
	agentTP, _ := helpers.Thumbprint(agentPub)

	su, err := helpers.SignURLEd25519(priv, "ex.v1", "https://cdn.example/a", agentTP, time.Unix(1700000300, 0))
	if err != nil {
		t.Fatal(err)
	}
	v, err := helpers.VerifyURLEd25519(su.URL, pub, time.Unix(1700000100, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !v.Bound() || v.AgentID != agentTP {
		t.Fatalf("expected bound URL with agent_id=%s, got %+v", agentTP, v)
	}
	// Correct key passes PoP.
	if err := v.CheckProofOfPossession(agentPub); err != nil {
		t.Errorf("PoP with bound key: %v", err)
	}
	// A different key fails PoP.
	_, otherPub := harness.Key(t, "helpers/TestSignURL_agentBoundPoP/3").Pair()
	if err := v.CheckProofOfPossession(otherPub); !errors.Is(err, helpers.ErrProofOfPossessionMismatch) {
		t.Errorf("PoP mismatch err = %v", err)
	}
}

func TestVerifyURL_bearerPoP(t *testing.T) {
	priv, pub := harness.Key(t, "helpers/TestVerifyURL_bearerPoP/1").Pair()
	su, _ := helpers.SignURLEd25519(priv, "ex.v1", "https://cdn.example/a", "", time.Unix(1700000300, 0))
	v, _ := helpers.VerifyURLEd25519(su.URL, pub, time.Unix(1700000100, 0))
	_, somePub := harness.Key(t, "helpers/TestVerifyURL_bearerPoP/2").Pair()
	if err := v.CheckProofOfPossession(somePub); !errors.Is(err, helpers.ErrURLNotAgentBound) {
		t.Errorf("bearer PoP err = %v, want ErrURLNotAgentBound", err)
	}
}

func TestVerifyURL_tamperedAgentID(t *testing.T) {
	priv, pub := harness.Key(t, "helpers/TestVerifyURL_tamperedAgentID/1").Pair()
	su, _ := helpers.SignURLEd25519(priv, "", "https://cdn.example/a", "AAAA", time.Unix(1700000300, 0))
	// Tamper the agent_id after signing.
	parsed, _ := url.Parse(su.URL)
	q := parsed.Query()
	q.Set(helpers.AgentIDParam, "BBBB")
	parsed.RawQuery = q.Encode()
	_, err := helpers.VerifyURLEd25519(parsed.String(), pub, time.Unix(1700000100, 0))
	if !errors.Is(err, helpers.ErrURLSignatureInvalid) {
		t.Errorf("err = %v, want ErrURLSignatureInvalid", err)
	}
}

func TestVerifyURL_wrongKey(t *testing.T) {
	priv, _ := harness.Key(t, "helpers/TestVerifyURL_wrongKey/1").Pair()
	_, other := harness.Key(t, "helpers/TestVerifyURL_wrongKey/2").Pair()
	su, _ := helpers.SignURLEd25519(priv, "", "https://cdn.example/a", "", time.Unix(1700000300, 0))
	if _, err := helpers.VerifyURLEd25519(
		su.URL,
		other,
		time.Unix(1700000100, 0),
	); !errors.Is(
		err,
		helpers.ErrURLSignatureInvalid,
	) {
		t.Errorf("err = %v, want ErrURLSignatureInvalid", err)
	}
}

// TestVerifyURL_anExpWithASignIsBadExpEncoding refuses an exp written with a sign, "-"
// or a percent-encoded "+", as bad_exp_encoding, before the signature is checked.
func TestVerifyURL_anExpWithASignIsBadExpEncoding(t *testing.T) {
	_, pub := harness.Key(t, "helpers/TestVerifyURL_anExpWithASignIsBadExpEncoding/1").Pair()
	for _, exp := range []string{"-5", "%2B1700000300"} {
		_, err := helpers.VerifyURLEd25519(
			"https://cdn.example/d?exp="+exp+"&kid=k&sig=AAAA", pub, time.Unix(1700000100, 0))
		if got := helpers.RefusalReason(err); got != string(helpers.URLBadExpiryEncoding) {
			t.Errorf("exp=%s: RefusalReason = %q, want %q (err=%v)", exp, got, helpers.URLBadExpiryEncoding, err)
		}
	}
}

// TestVerifyURLEd25519_KeepsARefusalBeforeExpiryPastExp verifies each signedurl row
// refused for something other than expiry again at a clock past every row's exp, and
// requires the same refusal.
func TestVerifyURLEd25519_KeepsARefusalBeforeExpiryPastExp(t *testing.T) {
	var pastExp int64
	for _, row := range readCorpusRows[vectorio.SignedURLRow](t, vectorio.SignedURLFile) {
		pastExp = max(pastExp, row.ExpUnix+1)
	}
	checked := map[helpers.URLFailure]bool{}
	for _, row := range refusedSignedURLRows(t) {
		reason, _ := vectorio.RefusalOf(row.Outcome)
		token := helpers.URLFailure(reason)
		if token == helpers.URLExpired {
			continue
		}
		checked[token] = true
		row.NowUnix = pastExp
		t.Run(vectorio.SignedURLPointer(row.Name), func(t *testing.T) { assertSignedURLRefusal(t, row, token) })
	}
	if !checked[helpers.URLSignatureMismatch] {
		t.Fatal("no signedurl row is refused as signature_mismatch, so the signature check is not covered")
	}
}

// A zero clock is the wall clock, never a verifier that skips the expiry: a URL whose
// exp is long past is refused.
func TestVerifyURL_aZeroClockIsTheWallClock(t *testing.T) {
	priv, pub := harness.Key(t, "helpers/TestVerifyURL_zeroClock/1").Pair()
	su, err := helpers.SignURLEd25519(priv, "ex.v1", "https://cdn.example/a?doc=1", "", time.Unix(1700000300, 0))
	if err != nil {
		t.Fatal(err)
	}
	_, err = helpers.VerifyURLEd25519(su.URL, pub, time.Time{})
	if got := helpers.RefusalReason(err); got != "expired" {
		t.Fatalf("a zero now: err = %v (reason %q), want expired", err, got)
	}
}
