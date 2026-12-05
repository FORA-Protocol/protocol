package resolvers_test

// The document readers dial through the SDK's guards: with no client supplied, each read
// goes through the guarded client, and each refusal reports the guard's token.

import (
	"context"
	"errors"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// A full URL is read as given, so one that does not form a request is refused with
// malformed_url before anything is dialed.
func TestReadWBADirectoryRefusesAURLThatDoesNotFormARequest(t *testing.T) {
	var rec harness.Recorder
	own := harness.OwnClient(t, harness.Target{}, harness.Recording(&rec, harness.Bytes(nil)))
	_, err := resolvers.ReadWBADirectory(context.Background(), "https://::1"+resolvers.WBADirectoryPath,
		resolvers.ReadOptions{Client: own})
	if !errors.Is(err, resolvers.ErrDirectoryUnavailable) || helpers.RefusalReason(err) != "malformed_url" {
		t.Fatalf("read of an unformable URL: %v (%q), want malformed_url", err, helpers.RefusalReason(err))
	}
	if urls := rec.URLs(); len(urls) != 0 {
		t.Fatalf("the read dialled %v", urls)
	}
	// The control: a URL that forms a request reaches the same client.
	_, _ = resolvers.ReadWBADirectory(context.Background(), "https://exchange.example"+resolvers.WBADirectoryPath,
		resolvers.ReadOptions{Client: own})
	if urls := rec.URLs(); len(urls) != 1 {
		t.Fatalf("the control read sent %v, want one request", urls)
	}
}
