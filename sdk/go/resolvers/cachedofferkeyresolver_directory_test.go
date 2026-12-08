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
	"sync/atomic"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

func TestCachedOfferKeyResolverNamesWhatTheDirectoryAnswered(t *testing.T) {
	_, jwk := newSigningKey("fetcher-answers", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	body := marshalWBA(jwk)
	var answer atomic.Value // http.HandlerFunc
	srv := harness.NewPeer(t)
	srv.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer.Load().(http.HandlerFunc)(w, r)
	}))
	// A zero TTL is the default five minutes and the clock never moves, so only a
	// fresh resolver reads the directory again.
	resolve := func() error {
		now := wbaAnchor
		_, err := offerKeyResolver(srv.Trust, 0, &now).Resolve(context.Background(), srv.Host)
		return err
	}

	answer.Store(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { writeSignedDirectory(w, r, body) }))
	if err := resolve(); err != nil {
		t.Fatalf("the signed directory: %v; want its one key", err)
	}

	for _, tc := range fetcherAnswerCases(body) {
		t.Run(tc.name, func(t *testing.T) {
			answer.Store(tc.handler)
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
	name    string
	handler http.HandlerFunc
	also    []error // the sentinels the failure carries beside ErrDirectoryUnavailable
}

// fetcherAnswerCases are the answers a directory of body can give that are not it.
func fetcherAnswerCases(body []byte) []fetcherAnswerCase {
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	return []fetcherAnswerCase{
		{"404", status(http.StatusNotFound), []error{resolvers.ErrDocumentNotFound}},
		{"a redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		}, []error{resolvers.ErrRedirectRefused}},
		{"503", status(http.StatusServiceUnavailable), nil},
		{
			"the JWK Set media type",
			func(w http.ResponseWriter, r *http.Request) { writeDirectoryAsJWKSet(w, r, body) },
			[]error{resolvers.ErrMediaTypeRefused},
		},
		{"a Content-Digest that does not match", func(w http.ResponseWriter, r *http.Request) {
			writeDirectoryWithWrongDigest(w, r, body)
		}, []error{helpers.ErrDirectoryResponseUnsigned, helpers.ErrDigestMismatch}},
	}
}

// A directory's response signatures are judged at the clock the resolver is given, the
// one it selects keys with, so the two agree: a directory signed for a window the clock
// is inside yields its key, and the same directory read on the wall clock, long past the
// window, yields none.
func TestCachedOfferKeyResolverJudgesResponseSignaturesAtItsClock(t *testing.T) {
	created := int64(1_000_000_000)
	expires := created + 60
	inWindow := time.Unix(created+30, 0)
	priv, jwk := newSigningKey("fetcher-clock", inWindow.Add(-time.Hour), inWindow.Add(time.Hour))
	body := marshalWBA(jwk)
	srv := harness.NewPeer(t)
	srv.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeSignedDirectoryWindow(w, r, body, created, expires)
	}))
	ctx := context.Background()

	// The wall clock is long past the window, so the response signature has expired
	// and the key it signed is not handed out.
	wall := resolvers.NewCachedOfferKeyResolver(resolvers.CachedOfferKeyResolverConfig{RootCAs: srv.Trust})
	if _, err := wall.Resolve(ctx, srv.Host); !errors.Is(err, resolvers.ErrUnknownKey) {
		t.Fatalf("at the wall clock: err = %v, want ErrUnknownKey", err)
	}

	clk := harness.NewClock(t, inWindow)
	shared := resolvers.NewCachedOfferKeyResolver(resolvers.CachedOfferKeyResolverConfig{
		RootCAs: srv.Trust, Now: clk.Now, TTL: 10 * time.Second,
	})
	if key, err := shared.Resolve(ctx, srv.Host); err != nil || !key.Equal(priv.Public()) {
		t.Fatalf("inside the window: key %x, err %v; want the key the directory signed for", key, err)
	}
	// Read on every fetch, never captured when the resolver was built.
	clk.Advance(time.Unix(expires+1, 0).Sub(clk.Now()))
	if _, err := shared.Resolve(ctx, srv.Host); !errors.Is(err, resolvers.ErrUnknownKey) {
		t.Fatalf("after the window: err = %v, want ErrUnknownKey", err)
	}
}
