package connect_test

// Minting a fresh agent identity end to end: a key from helpers.GenerateKey, the
// directory document helpers.DirectoryDocument builds for it, served by an
// peer, and a signing transport from core.SigningTransportFor. The
// verifier is the SDK's own server verify face resolving the key through the WBA
// directory the covered Signature-Agent names — the lookup an Exchange runs — so the
// test proves a verifier can find the minted key, not only that a request was signed.

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"testing"
	"time"

	connectrpc "connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

func TestIdentityHelpers_MintAFreshAgent(t *testing.T) {
	priv, keyID, err := helpers.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	if want, _ := helpers.Thumbprint(pub); keyID != want {
		t.Fatalf("keyid = %q, want the key's thumbprint %q", keyID, want)
	}

	now := harness.Wall()
	doc := helpers.DirectoryDocument([]ed25519.PublicKey{pub}, 0, now)
	assertDirectoryKey(t, doc.GetKeys()[0], now)
	directory := directoryPeer(t, keyID, priv, doc, now)
	// The transport is given the directory's https origin and sends its well-known
	// URL as the Signature-Agent member. The verifier reads the origin back from
	// it, and the resolver reaches the directory's peer with the roots it trusts.
	origin := directory.URL

	keys := resolvers.NewWBAKeyResolver(resolvers.WBAKeyResolverOptions{RootCAs: directory.Trust})
	path, h := foraserver.NewCatalogServiceHandler(&recordingCatalog{}, foraserver.WithKeyResolver(keys),
		foraserver.WithReplayStore(harness.NewReplayStore()))
	mux := http.NewServeMux()
	mux.Handle(path, h)
	exchange := harness.NewPeer(t, harness.Serving(mux))

	// The signing transport sits over the transport a user would bring, the one that
	// trusts the exchange's peer.
	transport, err := core.SigningTransportFor(priv, origin, harness.OwnTransport(t, exchange.Target))
	if err != nil {
		t.Fatal(err)
	}
	client := forav1connect.NewCatalogServiceClient(harness.ClientOver(t, transport), exchange.URL)
	resp, err := client.RefreshCatalog(context.Background(), connectrpc.NewRequest(&forav1.RefreshCatalogRequest{
		Ver: helpers.ProtocolVersion, Exchange: vectorio.ExchangeHost, TenantId: "tenant-1",
	}))
	if err != nil {
		t.Fatalf("the verifier refused the minted identity: %v", err)
	}
	if !resp.Msg.GetStarted() {
		t.Errorf("answer = %v", resp.Msg)
	}

	if _, err := core.SigningTransportFor(priv[:10], origin, nil); err == nil {
		t.Error("a truncated key was accepted")
	}
}

// assertDirectoryKey checks the entry a minted key has in its directory document.
func assertDirectoryKey(t *testing.T, jwk *forav1.JsonWebKey, now time.Time) {
	t.Helper()
	if jwk.GetKty() != "OKP" || jwk.GetCrv() != "Ed25519" || jwk.GetAlg() != "EdDSA" || jwk.GetUse() != "sig" {
		t.Errorf("key = %v", jwk)
	}
	notAfter, _ := time.Parse(time.RFC3339, jwk.GetNotAfter())
	if notAfter.Sub(now) < helpers.DefaultKeyValidity-time.Second {
		t.Errorf("not_after = %s, want DefaultKeyValidity from now", jwk.GetNotAfter())
	}
}

// directoryPeer serves doc as the profile requires: its own media type, and a
// response signed by the key it lists for the authority it was fetched from.
func directoryPeer(
	t *testing.T, keyID string, priv ed25519.PrivateKey, doc proto.Message, now time.Time,
) *harness.Peer {
	t.Helper()
	body, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := helpers.NewEd25519Signer(keyID, priv)
	if err != nil {
		t.Fatal(err)
	}
	directory := harness.NewPeer(t, harness.Named("agent"))
	directory.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sig, err := helpers.SignDirectoryResponse(r.Context(), r.Host, body, []helpers.Signer{signer},
			helpers.DirectoryResponseWindow{Created: now.Unix(), Expires: now.Add(time.Hour).Unix()})
		if err != nil {
			t.Errorf("sign directory response: %v", err)
		}
		sig.Apply(w.Header())
		w.Header().Set("Content-Type", resolvers.WBADirectoryMediaType)
		_, _ = w.Write(body)
	}))
	return directory
}
