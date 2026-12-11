package helpers_test

import (
	"crypto/ed25519"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// TestOutermostSigner pins the profile 1.1 caller rule on a forwarded request:
// the caller is the one signature no other signature covers. Each request is
// signed with the SDK's own signers and verified with
// VerifyMultisigRequestResolved before the caller is named, as a recipient does.
// The caller's identity is the host of its key directory's origin.
func TestOutermostSigner(t *testing.T) {
	agent, broker := newHop(t, "agent.v1", tAgent), newHop(t, "broker.v1", tBroker)
	third := newHop(t, "c.v1", "https://c.example")
	for _, c := range []struct {
		name   string
		cover  bool
		hops   []hop
		want   string
		wantOK bool
	}{
		{"one signature is the caller", false, []hop{agent}, "agent.example", true},
		{"a Broker that covers the agent's signature is the caller", true, []hop{agent, broker}, "broker.example", true},
		{"the last of a covering chain is the caller", true, []hop{agent, broker, third}, "c.example", true},
		{"two uncovered signatures name no caller", false, []hop{agent, broker}, "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, ok := callerOf(t, c.cover, c.hops...)
			if ok != c.wantOK {
				t.Fatalf("OutermostSigner ok = %v, want %v", ok, c.wantOK)
			}
			if ok {
				requireSigner(t, got, c.want)
			}
		})
	}
}

// requireSigner checks that the caller's identity is host, read from its key
// directory's origin.
func requireSigner(t *testing.T, got helpers.VerifiedRequest, host string) {
	t.Helper()
	signer, err := got.SignerHost()
	if err != nil || signer.String() != host {
		t.Fatalf("SignerHost = %q, %v; want %q", signer, err, host)
	}
	if wantDir := "https://" + host + "/.well-known/http-message-signatures-directory"; got.KeyDirectory != wantDir {
		t.Fatalf("KeyDirectory = %q, want %q", got.KeyDirectory, wantDir)
	}
}

// TestOutermostSigner_refusesAResultOfAnotherRequest: the verified list must be
// the one returned for this request's header. A list of another length names no
// caller, and so does a header with no signature at all.
func TestOutermostSigner_refusesAResultOfAnotherRequest(t *testing.T) {
	agent, broker := newHop(t, "agent.v1", tAgent), newHop(t, "broker.v1", tBroker)
	body := []byte(`{"q":1}`)
	req := profileRequest(t, body, "")
	signHops(t, req, body, false, agent, broker)
	verified, err := verifyAll(t, req, body, resolverFor(agent, broker), 0)
	if err != nil || len(verified) != 2 {
		t.Fatalf("verify: %d verified, %v; want both signatures", len(verified), err)
	}
	// Two signatures are left uncovered, so the request names no caller; a list
	// holding only the first must not turn the agent into one.
	if _, ok := helpers.OutermostSigner(req.Header, verified[:1]); ok {
		t.Error("a verified list of another length named a caller")
	}
	if _, ok := helpers.OutermostSigner(profileRequest(t, body, "").Header, verified); ok {
		t.Error("an unsigned header named a caller")
	}
}

// TestSignerHost keeps the port of the signer's directory, and names a host only for
// a signature whose key a DirectoryKeyResolver found in the directory it names: a
// signature verified with a StaticKeyResolver, which answers from no directory, and a
// VerifiedRequest the caller builds name none, refused for unknown_key.
func TestSignerHost(t *testing.T) {
	ported := newHop(t, "b.v1", "https://broker-one.example:8443")
	got, ok := callerOf(t, false, ported)
	if !ok {
		t.Fatal("a one-signature request named no caller")
	}
	requireSigner(t, got, "broker-one.example:8443")

	body := []byte(`{"q":1}`)
	req := profileRequest(t, body, "")
	signHops(t, req, body, false, ported)
	static := helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{ported.signer.KeyID(): ported.pub})
	verified, err := verifyAll(t, req, body, static, 0)
	if err != nil || len(verified) != 1 {
		t.Fatalf("verify with a static resolver: %d verified, %v; want the signature", len(verified), err)
	}
	_, err = verified[0].SignerHost()
	_ = stack.Refused(t, err, "unknown_key")
	_, err = helpers.VerifiedRequest{SignatureAgent: "https://broker-one.example"}.SignerHost()
	_ = stack.Refused(t, err, "unknown_key")
}
