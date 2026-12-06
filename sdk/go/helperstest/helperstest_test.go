package helperstest_test

// The test signers reproduce what the shared corpora record for "a signer without the
// check", answer exactly as the signers they twin for every other input, and produce
// nothing a production verifier accepts.

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/helperstest"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

type corpus[T any] struct {
	Vectors []T `json:"vectors"`
	Refused []T `json:"refused"`
}

func load[T any](t *testing.T, name string) corpus[T] {
	t.Helper()
	path := filepath.Join("..", "helpers", "testdata", name)
	var c corpus[T]
	if err := vectorio.Load(path, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Vectors) == 0 || len(c.Refused) == 0 {
		t.Fatalf("%s carries %d vectors and %d refused rows; both are needed", path, len(c.Vectors), len(c.Refused))
	}
	return c
}

func TestTheRefusedOfferAcceptancesAreReproduced(t *testing.T) {
	empties := map[string]bool{}
	for _, row := range load[vectorio.OfferAcceptanceRow](t, "acceptance-vectors.json").Refused {
		t.Run(row.Name, func(t *testing.T) { reproduceRefusedOffer(t, row) })
		empties[row.Empty] = true
	}
	if !empties["requester_id"] || !empties["requester_domain"] {
		t.Errorf("the refused rows cover %v; both requester fields are needed", empties)
	}
}

func reproduceRefusedOffer(t *testing.T, row vectorio.OfferAcceptanceRow) {
	t.Helper()
	priv, pub := harness.KeyFromSeed(t, row.SeedHex).Pair()
	offer, requester := row.OfferInput()
	canonical, err := helperstest.CanonicalAcceptanceBytesAnyRequester(offer, requester, row.IdempotencyKey)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if string(canonical) != row.CanonicalJCS {
		t.Errorf("bytes = %s, want %s", canonical, row.CanonicalJCS)
	}
	sig, err := helperstest.SignOfferAcceptanceAnyRequester(priv, offer, requester, row.IdempotencyKey)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if sig != row.SignatureHex {
		t.Errorf("signature = %s, want %s", sig, row.SignatureHex)
	}
	// The signature verifies over those bytes, and the protocol's own verifier
	// and signer refuse them anyway: the empty requester is the one fault.
	raw, _ := hex.DecodeString(sig)
	if !ed25519.Verify(pub, canonical, raw) {
		t.Error("the signature does not verify over the bytes it signs")
	}
	requireRequesterRefusal(t, "VerifyOfferAcceptance",
		helpers.VerifyOfferAcceptance(offer, requester, row.IdempotencyKey, sig, pub))
	_, err = helpers.SignOfferAcceptance(priv, offer, requester, row.IdempotencyKey)
	requireRequesterRefusal(t, "SignOfferAcceptance", err)
}

func TestTheRefusedRequestAcceptancesAreReproduced(t *testing.T) {
	empties := map[string]bool{}
	for _, row := range load[vectorio.RequestAcceptanceRow](t, "request-acceptance-vectors.json").Refused {
		t.Run(row.Name, func(t *testing.T) { reproduceRefusedRequest(t, row) })
		empties[row.Empty] = true
	}
	if !empties["requester_id"] || !empties["requester_domain"] {
		t.Errorf("the refused rows cover %v; both requester fields are needed", empties)
	}
}

func reproduceRefusedRequest(t *testing.T, row vectorio.RequestAcceptanceRow) {
	t.Helper()
	priv, pub := harness.KeyFromSeed(t, row.SeedHex).Pair()
	canonical, err := helperstest.CanonicalRequestAcceptanceBytesAnyRequester(row.Payload())
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if string(canonical) != row.CanonicalJCS {
		t.Errorf("bytes = %s, want %s", canonical, row.CanonicalJCS)
	}
	acceptance, err := helperstest.SignRequestAcceptanceAnyRequester(priv, row.RequestInput())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if acceptance.GetSignature() != row.SignatureHex {
		t.Errorf("signature = %s, want %s", acceptance.GetSignature(), row.SignatureHex)
	}
	if !proto.Equal(acceptance.GetPayload(), row.Payload()) {
		t.Errorf("payload = %v, want %v", acceptance.GetPayload(), row.Payload())
	}
	if acceptance.GetSignatureAlgorithm() != helpers.AcceptanceSignatureAlgorithm {
		t.Errorf(
			"algorithm = %q, want %q",
			acceptance.GetSignatureAlgorithm(),
			helpers.AcceptanceSignatureAlgorithm,
		)
	}
	_, err = helpers.VerifyRequestAcceptance(row.RequestInput(), acceptance, pub)
	requireRequesterRefusal(t, "VerifyRequestAcceptance", err)
	_, err = helpers.SignRequestAcceptance(priv, row.RequestInput())
	requireRequesterRefusal(t, "SignRequestAcceptance", err)
}

// requireRequesterRefusal fails unless err refuses the empty requester.
func requireRequesterRefusal(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, helpers.ErrAcceptanceRequesterEmpty) {
		t.Errorf("%s = %v, want ErrAcceptanceRequesterEmpty", what, err)
	}
}

// On a requester that is named, the twins are the signers: same bytes, same signature.
func TestTheTwinsMatchTheSignersOnANamedRequester(t *testing.T) {
	requireOfferTwinMatches(t)
	requireRequestTwinMatches(t)
}

func requireOfferTwinMatches(t *testing.T) {
	t.Helper()
	for _, row := range load[vectorio.OfferAcceptanceRow](t, "acceptance-vectors.json").Vectors {
		priv, _ := harness.KeyFromSeed(t, row.SeedHex).Pair()
		offer, requester := row.OfferInput()
		want, wantErr := helpers.SignOfferAcceptance(priv, offer, requester, row.IdempotencyKey)
		got, err := helperstest.SignOfferAcceptanceAnyRequester(priv, offer, requester, row.IdempotencyKey)
		if wantErr != nil || err != nil || got != want || got != row.SignatureHex {
			t.Errorf("%s: twin %q (%v), signer %q (%v), corpus %q", row.Name, got, err, want, wantErr, row.SignatureHex)
		}
	}
}

func requireRequestTwinMatches(t *testing.T) {
	t.Helper()
	for _, row := range load[vectorio.RequestAcceptanceRow](t, "request-acceptance-vectors.json").Vectors {
		priv, _ := harness.KeyFromSeed(t, row.SeedHex).Pair()
		want, wantErr := helpers.SignRequestAcceptance(priv, row.RequestInput())
		got, err := helperstest.SignRequestAcceptanceAnyRequester(priv, row.RequestInput())
		if wantErr != nil || err != nil || !proto.Equal(got, want) || got.GetSignature() != row.SignatureHex {
			t.Errorf("%s: twin %v (%v), signer %v (%v)", row.Name, got, err, want, wantErr)
		}
	}
}

// refusalInputs are the key, requesters and offers the refused calls are made from.
type refusalInputs struct {
	priv             ed25519.PrivateKey
	named, noID      *forav1.Requester
	signed, unsigned *forav1.Offer
}

func newRefusalInputs(t *testing.T) refusalInputs {
	t.Helper()
	priv, _ := harness.Key(t, "helperstest-every-other-refusal").Pair()
	return refusalInputs{
		priv:     priv,
		named:    harness.Requester(),
		noID:     &forav1.Requester{Domain: harness.AgentHost},
		signed:   &forav1.Offer{Signature: "sig", Exchange: "one.example"},
		unsigned: &forav1.Offer{Exchange: "one.example"},
	}
}

// otherRefusal is one input the signer and its twin both refuse.
type otherRefusal struct {
	name    string
	calls   func() (func() error, func() error)
	wantErr string // set when the twin must differ: the next fault after the requester's
}

func offerBytesCalls(o *forav1.Offer, r *forav1.Requester) (func() error, func() error) {
	return func() error { _, err := helpers.CanonicalAcceptanceBytes(o, r, "idem"); return err },
		func() error { _, err := helperstest.CanonicalAcceptanceBytesAnyRequester(o, r, "idem"); return err }
}

func offerSignCalls(k ed25519.PrivateKey, o *forav1.Offer, r *forav1.Requester) (func() error, func() error) {
	return func() error { _, err := helpers.SignOfferAcceptance(k, o, r, "idem"); return err },
		func() error { _, err := helperstest.SignOfferAcceptanceAnyRequester(k, o, r, "idem"); return err }
}

func requestBytesCalls(p *forav1.AgentRequestAcceptancePayload) (func() error, func() error) {
	return func() error { _, err := helpers.CanonicalRequestAcceptanceBytes(p); return err },
		func() error { _, err := helperstest.CanonicalRequestAcceptanceBytesAnyRequester(p); return err }
}

func requestSignCalls(k ed25519.PrivateKey, q *forav1.TransactionRequest) (func() error, func() error) {
	return func() error { _, err := helpers.SignRequestAcceptance(k, q); return err },
		func() error { _, err := helperstest.SignRequestAcceptanceAnyRequester(k, q); return err }
}

// Every refusal but the requester's is the signer's own, in text and in order.
func TestEveryOtherRefusalIsKept(t *testing.T) {
	for _, c := range slices.Concat(otherOfferRefusals(t), otherRequestRefusals(t)) {
		t.Run(c.name, func(t *testing.T) {
			signer, twin := c.calls()
			signerErr, twinErr := signer(), twin()
			if signerErr == nil || twinErr == nil {
				t.Fatalf("signer %v, twin %v; both must refuse", signerErr, twinErr)
			}
			want := signerErr.Error()
			if c.wantErr != "" {
				want = c.wantErr
			}
			if twinErr.Error() != want {
				t.Errorf("twin = %q, want %q", twinErr.Error(), want)
			}
		})
	}
}

func otherOfferRefusals(t *testing.T) []otherRefusal {
	t.Helper()
	in := newRefusalInputs(t)
	priv, named, noID, signed, unsigned := in.priv, in.named, in.noID, in.signed, in.unsigned
	payload := func(items ...vectorio.RequestAcceptanceItem) *forav1.AgentRequestAcceptancePayload {
		return vectorio.RequestAcceptanceRow{
			Items: items, RequesterID: harness.AgentRequesterID, RequesterDomain: harness.AgentHost,
		}.Payload()
	}
	tooMany := make([]vectorio.RequestAcceptanceItem, 257)
	for i := range tooMany {
		tooMany[i] = vectorio.RequestAcceptanceItem{OfferSig: "sig", Exchange: "one.example"}
	}

	return []otherRefusal{
		{"nil offer", func() (func() error, func() error) { return offerBytesCalls(nil, named) }, ""},
		{"nil requester", func() (func() error, func() error) { return offerBytesCalls(signed, nil) }, ""},
		{"unsigned offer", func() (func() error, func() error) { return offerBytesCalls(unsigned, named) }, ""},
		{
			"unsigned offer and no requester id",
			func() (func() error, func() error) { return offerBytesCalls(unsigned, noID) },
			"",
		},
		{"short key", func() (func() error, func() error) { return offerSignCalls(priv[:3], signed, named) }, ""},
		{"nil payload", func() (func() error, func() error) { return requestBytesCalls(nil) }, ""},
		{"no items", func() (func() error, func() error) { return requestBytesCalls(payload()) }, ""},
		{"too many items", func() (func() error, func() error) { return requestBytesCalls(payload(tooMany...)) }, ""},
		{
			"an item with no signature", func() (func() error, func() error) {
				return requestBytesCalls(payload(vectorio.RequestAcceptanceItem{Exchange: "one.example"}))
			}, "",
		},
		{
			"an item naming no exchange", func() (func() error, func() error) {
				return requestBytesCalls(payload(vectorio.RequestAcceptanceItem{OfferSig: "sig"}))
			}, "",
		},
	}
}

func otherRequestRefusals(t *testing.T) []otherRefusal {
	t.Helper()
	in := newRefusalInputs(t)
	priv, named, noID, signed, unsigned := in.priv, in.named, in.noID, in.signed, in.unsigned
	req := vectorio.TransactionRequest
	return []otherRefusal{
		{
			"request: short key",
			func() (func() error, func() error) { return requestSignCalls(priv[:3], req(named, "idem", signed)) },
			"",
		},
		{"request: nil request", func() (func() error, func() error) { return requestSignCalls(priv, nil) }, ""},
		{"request: no items", func() (func() error, func() error) { return requestSignCalls(priv, req(named, "idem")) }, ""},
		{
			"request: an unsigned item",
			func() (func() error, func() error) { return requestSignCalls(priv, req(named, "idem", unsigned)) },
			"",
		},
		{
			"request: no requester id and no items",
			func() (func() error, func() error) { return requestSignCalls(priv, req(noID, "idem")) },
			"helpers: transaction request has no items",
		},
	}
}

// Production code never imports this package: what it signs, a conforming party must
// never send.
func TestNothingButTestsImportThisPackage(t *testing.T) {
	const self = "github.com/FORA-Protocol/protocol/sdk/go/helperstest"
	root := filepath.Join("..", "..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skippedDir(path, root, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		return reportImportOf(t, path, self)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func skippedDir(path, root, name string) bool {
	return name == "node_modules" || name == ".git" || strings.HasPrefix(name, ".") && path != root
}

// reportImportOf fails t when the Go file at path imports pkg.
func reportImportOf(t *testing.T, path, pkg string) error {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
	if err != nil {
		return err
	}
	for _, imp := range file.Imports {
		if p, _ := strconv.Unquote(imp.Path.Value); p == pkg {
			t.Errorf("%s imports %s", path, pkg)
		}
	}
	return nil
}
