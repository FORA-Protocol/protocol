package resolvers_test

// The document readers dial through the SDK's guards: with no client injected, each
// read goes through the guarded client, and each refusal reports the guard's token.

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/recorder"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

func TestReadManifestDialsThroughTheGuards(t *testing.T) {
	srv := documentOrigin(t, map[string]served{
		helpers.WellKnownPath:      {body: `{"ver":"1.0","role":"ROLE_EXCHANGE"}`, contentType: "application/json"},
		resolvers.WBADirectoryPath: {body: `{"keys":[` + readerJWK + `]}`, signed: true},
	})
	t.Run("address guard", func(t *testing.T) {
		_, err := resolvers.ReadManifest(context.Background(), srv.Listener.Addr().String(), resolvers.ReadOptions{})
		if !errors.Is(err, resolvers.ErrDirectoryUnavailable) || helpers.RefusalReason(err) != "address_refused" {
			t.Fatalf("loopback read through the guarded client: %v", err)
		}
	})
	t.Run("scheme guard", func(t *testing.T) {
		url := "http://" + srv.Listener.Addr().String() + resolvers.WBADirectoryPath
		_, err := resolvers.ReadWBADirectory(context.Background(), url, resolvers.ReadOptions{})
		if !errors.Is(err, resolvers.ErrDirectoryUnavailable) || helpers.RefusalReason(err) != "scheme_refused" {
			t.Fatalf("plaintext read through the guarded client: %v", err)
		}
	})
}

// A full URL is read as given, so one that does not form a request is refused with
// malformed_url before anything is dialed.
func TestReadWBADirectoryRefusesAURLThatDoesNotFormARequest(t *testing.T) {
	rec := &recorder.Transport{Answer: recorder.Reply(http.StatusOK, nil, "")}
	_, err := resolvers.ReadWBADirectory(context.Background(), "https://::1"+resolvers.WBADirectoryPath,
		resolvers.ReadOptions{Client: &http.Client{Transport: rec}})
	if !errors.Is(err, resolvers.ErrDirectoryUnavailable) || helpers.RefusalReason(err) != "malformed_url" {
		t.Fatalf("read of an unformable URL: %v (%q), want malformed_url", err, helpers.RefusalReason(err))
	}
	if urls := rec.URLs(); len(urls) != 0 {
		t.Fatalf("the read dialled %v", urls)
	}
}
