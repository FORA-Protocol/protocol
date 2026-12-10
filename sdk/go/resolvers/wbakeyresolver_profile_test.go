package resolvers_test

// The key directory under the Web Bot Auth profile, through WBAKeyResolver: every
// listed key is handed out whether or not the response is signed by it, the media
// type is the profile's, a redirect fails the fetch, and a request carrying two
// signatures has each one resolved in the directory its own Signature-Agent member
// names.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// TestWBAKeyResolver_handsOutEveryListedKey: a listed key resolves whether or not it
// signed the directory's response.
func TestWBAKeyResolver_handsOutEveryListedKey(t *testing.T) {
	t.Parallel()
	signedPriv, signedJWK := newSigningKey("signed", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	// A key whose private half no test registered, so the origin cannot sign with it.
	unsignedPub := harness.Key(t, "profile-unsigned").Public
	_, unsignedJWK := newSigningKey("unsigned-placeholder", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	unsignedJWK.X = jwkX(unsignedPub)

	origin := stack.NewOrigin(t)
	body := marshalWBA(signedJWK, unsignedJWK)
	origin.Directory(stack.DirectoryAnswer(t, origin.Host, body, stack.DirectorySigned, wbaAnchor))
	r := wbaResolver(origin.Trust)
	ctx := helpers.WithSignatureAgent(context.Background(), origin.URL)

	if _, err := r.Resolve(ctx, mustThumbprint(t, signedPriv.Public().(ed25519.PublicKey))); err != nil {
		t.Fatalf("the signing key: %v", err)
	}
	if key, err := r.Resolve(ctx, mustThumbprint(t, unsignedPub)); err != nil || !key.Equal(unsignedPub) {
		t.Fatalf("a key that did not sign the response: key %x, err %v; want the key", key, err)
	}
}

// TestWBAKeyResolver_refusesTheWrongMediaTypeAndRedirects: a directory served as
// application/jwk-set+json, or reached through a redirect, is a directory that is
// unavailable, never one whose keys are read. Each also carries its own sentinel,
// so a caller can tell the refusal from an outage.
func TestWBAKeyResolver_refusesTheWrongMediaTypeAndRedirects(t *testing.T) {
	t.Parallel()
	priv, jwk := newSigningKey("k-media", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	tp := mustThumbprint(t, priv.Public().(ed25519.PublicKey))
	body := marshalWBA(jwk)
	for name, tc := range map[string]struct {
		serve func(t *testing.T, srv *harness.Peer)
		also  error
	}{
		"the JWK Set media type": {func(t *testing.T, srv *harness.Peer) {
			srv.Route(resolvers.WBADirectoryPath,
				stack.DirectoryAnswer(t, srv.Host, body, stack.DirectoryJWKSetMediaType, wbaAnchor))
		}, resolvers.ErrMediaTypeRefused},
		"a redirect": {func(t *testing.T, srv *harness.Peer) {
			srv.Route(resolvers.WBADirectoryPath, harness.Redirect("/moved"))
			srv.Route("/moved", stack.DirectoryAnswer(t, srv.Host, body, stack.DirectorySigned, wbaAnchor))
		}, resolvers.ErrRedirectRefused},
	} {
		t.Run(name, func(t *testing.T) {
			srv := harness.NewPeer(t)
			tc.serve(t, srv)
			ctx := helpers.WithSignatureAgent(context.Background(), srv.URL)
			_, err := wbaResolver(srv.Trust).Resolve(ctx, tp)
			if !errors.Is(err, resolvers.ErrDirectoryUnavailable) || !errors.Is(err, tc.also) {
				t.Fatalf("err = %v, want ErrDirectoryUnavailable with %v", err, tc.also)
			}
		})
	}
}

// TestWBAKeyResolver_eachSignatureInItsOwnDirectory signs one request as an agent
// and a broker, each publishing its key only in its own directory, and verifies
// both signatures through one resolver. Swapping which member the broker's
// signature covers sends its keyid to the agent's directory, where it is unknown.
func TestWBAKeyResolver_eachSignatureInItsOwnDirectory(t *testing.T) {
	t.Parallel()
	agentPriv, agentJWK := newSigningKey("agent-dir", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	brokerPriv, brokerJWK := newSigningKey("broker-dir", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	agentOrigin, brokerOrigin := stack.NewOrigin(t), stack.NewOrigin(t, harness.Named("exchange"))
	agentOrigin.Directory(marshalWBA(agentJWK))
	brokerOrigin.Directory(marshalWBA(brokerJWK))
	httpsOrigin := func(o *stack.Origin) string { return o.URL } // a TLS origin, as a member names it

	signer := func(priv ed25519.PrivateKey) helpers.Signer {
		s, err := helpers.NewEd25519Signer(mustThumbprint(t, priv.Public().(ed25519.PublicKey)), priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	body := []byte(`{"q":"two directories"}`)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		vectorio.ExchangeURL+"/fora.v1.ExchangeService/DiscoverResources",
		bytes.NewReader(body),
	)
	if err != nil {
		t.Fatal(err)
	}
	created := wbaAnchor.Unix()
	opts := func(origin string) helpers.SignOptions {
		return helpers.SignOptions{Created: created, Expires: created + 300, SignatureAgent: origin}
	}
	if err := helpers.SignRequest(
		context.Background(),
		req,
		body,
		signer(agentPriv),
		opts(httpsOrigin(agentOrigin)),
	); err != nil {
		t.Fatal(err)
	}
	if err := helpers.AppendSignature(
		context.Background(),
		req,
		body,
		signer(brokerPriv),
		opts(httpsOrigin(brokerOrigin)),
	); err != nil {
		t.Fatal(err)
	}
	r := wbaResolver(agentOrigin.Trust)
	vopts := helpers.VerifyOptions{Now: wbaAnchor.Add(time.Minute)}
	verified, err := helpers.VerifyMultisigRequestResolved(context.Background(), req, body, r, vopts)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(verified) != 2 || verified[0].SignatureAgent != httpsOrigin(agentOrigin) ||
		verified[1].SignatureAgent != httpsOrigin(brokerOrigin) {
		t.Fatalf("verified = %+v", verified)
	}

	// Point sig2's member at the agent's directory: its signature no longer
	// verifies, and nothing resolves the broker's key from the agent's directory.
	swapped := req.Clone(context.Background())
	swapped.Header.Set(helpers.SignatureAgentHeader,
		`sig1="`+httpsOrigin(agentOrigin)+`", sig2="`+httpsOrigin(agentOrigin)+`"`)
	if _, err := helpers.VerifyMultisigRequestResolved(context.Background(), swapped, body, r, vopts); err == nil {
		t.Fatal("a broker signature verified after its member was pointed at the agent's directory")
	}
}

func jwkX(pub ed25519.PublicKey) string { return base64.RawURLEncoding.EncodeToString(pub) }

// TestWBAKeyResolver_fetchesOverHTTPSOnly: the directory of an https member is
// fetched over https, and no option makes the resolver fetch it in plaintext. A
// directory named by an http member is unavailable, and no connection is opened for it.
func TestWBAKeyResolver_fetchesOverHTTPSOnly(t *testing.T) {
	t.Parallel()
	priv, jwk := newSigningKey("plain-only", wbaAnchor.Add(-time.Hour), wbaAnchor.Add(time.Hour))
	tp := mustThumbprint(t, priv.Public().(ed25519.PublicKey))
	origin := stack.NewOrigin(t)
	origin.Directory(marshalWBA(jwk))

	// The control: the https member resolves, so the directory is served and a read of
	// it is possible.
	https := helpers.WithSignatureAgent(context.Background(), origin.URL)
	if _, err := wbaResolver(origin.Trust).Resolve(https, tp); err != nil {
		t.Fatalf("the https member: %v", err)
	}
	opened := origin.Connections()

	plaintext := helpers.WithSignatureAgent(context.Background(), "http://"+origin.Host)
	_, err := wbaResolver(origin.Trust).Resolve(plaintext, tp)
	if !errors.Is(err, helpers.ErrUnknownKey) || helpers.RefusalReason(err) != "scheme_refused" {
		t.Fatalf("err = %v, want ErrUnknownKey with the scheme_refused refusal: not a directory this resolver reads", err)
	}
	if n := origin.Connections(); n != opened {
		t.Fatalf("the http member opened %d connections to the directory; it must be refused first", n-opened)
	}
}
