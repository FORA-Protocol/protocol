package stack

// A Signature-Agent member as a corpus row sends it, and a signer that signs it as
// sent. A replay cannot send a row's own bytes when their window is fixed, so it signs
// afresh with the SDK signer; signing over the row's member, not the SDK's, keeps the
// request to the row's one fault, the member, whatever order a verifier checks in.

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/dunglas/httpsfv"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// memberComponent is the covered component that names the Signature-Agent member a
// signature follows: keyed, or plain in the legacy String form.
var memberComponent = regexp.MustCompile(`"signature-agent"(;key="[^"]*")?`)

// keyedPrefix starts a keyed Signature-Agent component; the member's key follows.
const keyedPrefix = `"signature-agent";key=`

// proofURL is the document a member's delivery proof is for (Member.VerifyProof).
const proofURL = "https://cdn.example/doc"

// Member is a Signature-Agent member as a corpus row sends it: the field lines of the
// header, and the component its signature covers them by, "signature-agent";key="<label>"
// or, in the legacy String form, "signature-agent".
type Member struct {
	Lines     []string
	Component string
}

// KeyedMember is the dictionary member sig1="value", covered as
// "signature-agent";key="sig1": the member of a signature labelled sig1.
func KeyedMember(value string) Member {
	return Member{Lines: []string{`sig1="` + value + `"`}, Component: keyedPrefix + `"sig1"`}
}

// MemberOf is the member r sends: its Signature-Agent field, any further line of that
// field, and the Signature-Agent component its Signature-Input covers.
func MemberOf(r vectorio.WBAVerifierRow) (Member, error) {
	component := memberComponent.FindString(r.SignatureInput)
	if component == "" {
		return Member{}, fmt.Errorf("stack: %s covers no Signature-Agent component: %q", r.Name, r.SignatureInput)
	}
	m := Member{Lines: []string{r.SignatureAgent}, Component: component}
	for _, name := range slices.Sorted(maps.Keys(r.ExtraHeaders)) {
		if !strings.EqualFold(name, helpers.SignatureAgentHeader) {
			return Member{}, fmt.Errorf("stack: %s carries a %s line, which is no part of a member", r.Name, name)
		}
		m.Lines = append(m.Lines, r.ExtraHeaders[name])
	}
	return m, nil
}

// Signer is s, signing each signature base with m in place of the member the SDK signer
// wrote: the member's line holds m's value, as a verifier rebuilds it, and the signature
// parameters cover m's component. A request or a proof signed with it that carries m
// (Apply) has a signature that verifies over m.
func (m Member) Signer(s helpers.Signer) helpers.Signer { return memberSigner{Signer: s, member: m} }

// VerifyProof is what helpers.VerifyAgentBinding answers a delivery proof that carries m,
// as a fetcher sends it: a proof of a GET of a document, signed through Signer by a key of
// the harness at the harness clock.
func (m Member) VerifyProof(tb testing.TB) (*helpers.VerifiedAgentBinding, error) {
	tb.Helper()
	key := harness.Key(tb, "member-proof")
	signer, keyID := Signer(tb, key)
	now := harness.NewClock(tb).Now()
	proof, err := helpers.SignAgentBinding(tb.Context(), m.Signer(signer), key.Public, helpers.PoPOptions{
		URL: proofURL, Created: now.Unix(), Expires: now.Unix() + 60, SignatureAgent: harness.AgentDirectory,
	})
	if err != nil {
		tb.Fatal(err)
	}
	h := http.Header{}
	proof.Apply(h)
	if err := m.Apply(h); err != nil {
		tb.Fatal(err)
	}
	return helpers.VerifyAgentBinding(http.MethodGet, proofURL, h, keyID, helpers.PoPVerifyOptions{Now: now})
}

// Apply puts m on h, the header of a request or a proof signed with Signer: the component
// in Signature-Input, and the Signature-Agent field lines.
func (m Member) Apply(h http.Header) error {
	signed := h.Get("Signature-Input")
	if !memberComponent.MatchString(signed) {
		return fmt.Errorf("stack: no Signature-Agent component in %q", signed)
	}
	h.Set("Signature-Input", m.swap(signed))
	h.Del(helpers.SignatureAgentHeader)
	for _, line := range m.Lines {
		h.Add(helpers.SignatureAgentHeader, line)
	}
	return nil
}

// memberSigner is the signer Member.Signer returns.
type memberSigner struct {
	helpers.Signer
	member Member
}

// Sign signs base with its Signature-Agent line and covered component replaced by the
// member's.
func (s memberSigner) Sign(ctx context.Context, base []byte) ([]byte, error) {
	rebased, err := s.member.rebase(base)
	if err != nil {
		return nil, err
	}
	return s.Signer.Sign(ctx, rebased)
}

// rebase is base with its Signature-Agent line and the component in its signature
// parameters replaced by m's.
func (m Member) rebase(base []byte) ([]byte, error) {
	value, err := m.value()
	if err != nil {
		return nil, err
	}
	lines := bytes.Split(base, []byte("\n"))
	found := false
	for i, line := range lines {
		switch {
		case bytes.HasPrefix(line, []byte(`"signature-agent"`)):
			lines[i], found = []byte(m.Component+": "+value), true
		case bytes.HasPrefix(line, []byte(`"@signature-params": `)):
			lines[i] = []byte(m.swap(string(line)))
		}
	}
	if !found {
		return nil, fmt.Errorf("stack: the signature base carries no Signature-Agent line:\n%s", base)
	}
	return bytes.Join(lines, []byte("\n")), nil
}

// value is m's value in a signature base, as a verifier rebuilds it: the serialized
// dictionary member the component's key names, or, in the legacy String form, the field
// lines joined.
func (m Member) value() (string, error) {
	key, keyed := strings.CutPrefix(m.Component, keyedPrefix)
	if !keyed {
		return strings.TrimSpace(strings.Join(m.Lines, ", ")), nil
	}
	dict, err := httpsfv.UnmarshalDictionary(m.Lines)
	if err != nil {
		return "", fmt.Errorf("stack: the member's field is not a dictionary: %w", err)
	}
	member, ok := dict.Get(strings.Trim(key, `"`))
	if !ok {
		return "", fmt.Errorf("stack: no member %s in %q", key, m.Lines)
	}
	return httpsfv.Marshal(member)
}

// swap is s with the Signature-Agent component it covers replaced by m's.
func (m Member) swap(s string) string { return memberComponent.ReplaceAllLiteralString(s, m.Component) }
