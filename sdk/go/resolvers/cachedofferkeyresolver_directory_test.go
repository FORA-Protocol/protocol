package resolvers_test

// The offer-key cache's directory read, as a caller that classifies its failures sees
// them. Every failure is ErrDirectoryUnavailable,
// so a fail-closed caller halts on all of them; a 404, a redirect, the wrong media
// type and a response whose signatures cannot be checked also carry a sentinel of
// their own, so a caller can tell what the directory answered from an outage
// without reading the message.

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

func TestCachedOfferKeyResolverNamesWhatTheDirectoryAnswered(t *testing.T) {
	_, jwk := newSigningKey("fetcher-answers", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	body := marshalWBA(jwk)
	srv := harness.NewPeer(t)
	// A zero TTL is the default five minutes and the clock never moves, so only a
	// fresh resolver reads the directory again.
	resolve := func() error {
		now := wbaAnchor
		_, err := offerKeyResolver(srv.Trust, 0, &now).Resolve(context.Background(), srv.Host)
		return err
	}

	srv.Answer(stack.DirectoryAnswer(t, srv.Host, body, stack.DirectorySigned, wbaAnchor))
	if err := resolve(); err != nil {
		t.Fatalf("the signed directory: %v; want its one key", err)
	}

	for _, tc := range fetcherAnswerCases(t, srv.Host, body) {
		t.Run(tc.name, func(t *testing.T) {
			srv.Answer(tc.answer)
			before := len(srv.Requests())
			err := resolve()
			if len(srv.Requests()) == before {
				t.Fatal("the directory was never asked")
			}
			if !errors.Is(err, resolvers.ErrDirectoryUnavailable) || errors.Is(err, resolvers.ErrUnknownKey) {
				t.Fatalf("err = %v, want ErrDirectoryUnavailable and never ErrUnknownKey", err)
			}
			requireOnlySentinels(t, err, tc.also...)
		})
	}

	t.Run("a host that does not answer", func(t *testing.T) {
		// The connection ends with no response: the read fails below HTTP, as it does
		// against a host that is down.
		srv.Answer(harness.Reset())
		err := resolve()
		if !errors.Is(err, resolvers.ErrDirectoryUnavailable) {
			t.Fatalf("err = %v, want ErrDirectoryUnavailable", err)
		}
		requireOnlySentinels(t, err)
	})
}

// requireOnlySentinels holds err to matching exactly want among the sentinels that say
// what the directory answered.
func requireOnlySentinels(t *testing.T, err error, want ...error) {
	t.Helper()
	for _, sentinel := range []error{
		resolvers.ErrDocumentNotFound, resolvers.ErrRedirectRefused, resolvers.ErrMediaTypeRefused,
		helpers.ErrDirectoryResponseUnsigned, helpers.ErrDigestMismatch,
	} {
		if got, wanted := errors.Is(err, sentinel), slices.Contains(want, sentinel); got != wanted {
			t.Errorf("err = %v: errors.Is(%v) = %v, want %v", err, sentinel, got, wanted)
		}
	}
}

type fetcherAnswerCase struct {
	name   string
	answer harness.Answer
	also   []error // the sentinels the failure carries beside ErrDirectoryUnavailable
}

// fetcherAnswerCases are the answers a directory of body, served under authority, can
// give that are not it.
func fetcherAnswerCases(tb testing.TB, authority string, body []byte) []fetcherAnswerCase {
	tb.Helper()
	status := func(code int) harness.Answer { return harness.Bytes(nil).WithStatus(code) }
	return []fetcherAnswerCase{
		{"404", status(http.StatusNotFound), []error{resolvers.ErrDocumentNotFound}},
		{"a redirect", harness.Redirect("/elsewhere"), []error{resolvers.ErrRedirectRefused}},
		{"503", status(http.StatusServiceUnavailable), nil},
		{
			"the JWK Set media type",
			stack.DirectoryAnswer(tb, authority, body, stack.DirectoryJWKSetMediaType, wbaAnchor),
			[]error{resolvers.ErrMediaTypeRefused},
		},
	}
}
