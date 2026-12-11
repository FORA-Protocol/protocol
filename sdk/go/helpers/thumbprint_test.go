package helpers_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// sharedVectors is the cross-language fixture the Go, TS, and Python thumbprint
// implementations are all pinned to (reference-implementation ADR-013 D4). It is the same vector set used
// by the service-internal implementations this L1 helper relocates.
const sharedVectors = "testdata/thumbprint-vectors.json"

type thumbprintVector struct {
	Outcome         string `json:"outcome"`
	PublicKeyB64URL string `json:"public_key_b64url"`
	Thumbprint      string `json:"thumbprint"`
}

type vectorFile struct {
	Vectors []thumbprintVector `json:"vectors"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	var vf vectorFile
	if err := vectorio.Load(filepath.Clean(sharedVectors), &vf); err != nil {
		t.Fatal(err)
	}
	if len(vf.Vectors) == 0 {
		t.Fatal("shared vectors file has no vectors")
	}
	return vf
}

func TestThumbprintSharedVectors(t *testing.T) {
	t.Parallel()
	vf := loadVectors(t)
	for _, v := range vf.Vectors {
		t.Run(vectorio.Pointer("thumbprint", v.PublicKeyB64URL), func(t *testing.T) {
			t.Parallel()
			pub, err := base64.RawURLEncoding.DecodeString(v.PublicKeyB64URL)
			if err != nil {
				t.Fatalf("decode pubkey fixture: %v", err)
			}
			got, err := helpers.Thumbprint(ed25519.PublicKey(pub))
			if outcome := vectorio.OutcomeOf(t, v.PublicKeyB64URL, err, helpers.RefusalReason); outcome != v.Outcome {
				t.Fatalf("outcome %s, want %s (err %v)", outcome, v.Outcome, err)
			}
			if got != v.Thumbprint {
				t.Errorf("thumbprint mismatch\n got: %s\nwant: %s", got, v.Thumbprint)
			}
		})
	}
}

func TestThumbprintBytesMatchesString(t *testing.T) {
	t.Parallel()
	v := firstAccepted(t, loadVectors(t))
	pub, err := base64.RawURLEncoding.DecodeString(v.PublicKeyB64URL)
	if err != nil {
		t.Fatalf("decode pubkey fixture: %v", err)
	}
	sum, err := helpers.ThumbprintBytes(ed25519.PublicKey(pub))
	if err != nil {
		t.Fatalf("ThumbprintBytes: %v", err)
	}
	if got := base64.RawURLEncoding.EncodeToString(sum[:]); got != v.Thumbprint {
		t.Errorf("base64url(ThumbprintBytes) = %s, want %s", got, v.Thumbprint)
	}
}

func firstAccepted(t *testing.T, vf vectorFile) thumbprintVector {
	t.Helper()
	for _, v := range vf.Vectors {
		if v.Outcome == vectorio.Accepted {
			return v
		}
	}
	t.Fatal("shared vectors file has no accepted vector")
	return thumbprintVector{}
}

func TestThumbprintRejectsBadLength(t *testing.T) {
	t.Parallel()
	for _, n := range []int{0, 16, 31, 33, 64} {
		if _, err := helpers.Thumbprint(make(ed25519.PublicKey, n)); err == nil {
			t.Errorf("len=%d: expected error, got nil", n)
		}
	}
}

func TestThumbprintRealKey(t *testing.T) {
	t.Parallel()
	_, pub := harness.Key(t, "helpers/TestThumbprintRealKey/1").Pair()
	tp, err := helpers.Thumbprint(pub)
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(tp)
	if err != nil {
		t.Fatalf("thumbprint not base64url-no-pad: %v", err)
	}
	if len(decoded) != 32 {
		t.Errorf("digest length = %d, want 32", len(decoded))
	}
}
