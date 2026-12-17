package helpers

// The two Signature-Agent member forms the multisig emitter signs its chains in: the
// well-known key directory URL the Go signers send, and the bare origin SDK v1.2 and
// earlier sent, which every FORA verifier still completes to that URL; and the
// refused chains emitted in each form. The shipped signers complete an origin, so a
// hop in the origin form is signed by hand, through sigParams, like every other form
// the shipped signer does not make.

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// signHopInOriginForm appends h's signature by hand, with the covered set and
// parameters AppendSignature would use, and its member written as the bare origin
// sig<N>="https://<host>".
func signHopInOriginForm(t *testing.T, req *http.Request, body []byte, h hopSpec) multisigHop {
	t.Helper()
	if req.Header.Get("Content-Digest") == "" {
		req.Header.Set("Content-Digest", ContentDigest(body))
	}
	bindAuthorization(req)
	signer, err := NewEd25519SignerFromSeed(h.keyID(t), fixedSeed(h.seedByte))
	if err != nil {
		t.Fatal(err)
	}
	prev, hasPrev, err := signatureToCover(req.Header, h.cover)
	if err != nil {
		t.Fatalf("cover previous: %v", err)
	}
	label := nextFreeLabel(req.Header)
	addSignatureAgentMember(req.Header, signatureAgentMember(label, h.directory))
	p := requestSigParams(label, signer, SignOptions{Created: msCreated, Expires: msExpires, Nonce: h.nonce})
	if hasPrev {
		p.Covered = coverEarlier(p.Covered, prev)
	}
	if err := signWithParams(context.Background(), req, p, signer, sigWriteAppend); err != nil {
		t.Fatalf("sign %s by hand: %v", label, err)
	}
	return h.record(t)
}

// inOriginForm makes h sign its member as its bare origin, sig<N>="https://<host>",
// the form SDK v1.2 and earlier sent and every FORA verifier completes to the
// well-known key directory URL. The SDK signer now writes the URL, so such a hop is
// signed through signHopInOriginForm. A negative row signed this way is refused for the
// check it tests by a reader of either form, so the Python and TypeScript replays
// reach that check before their readers move to WG-01.
func (h hopSpec) inOriginForm() hopSpec {
	h.originForm = true
	return h
}

// signHopsInOriginForm is signHopsOn with every hop in the origin form.
func signHopsInOriginForm(t *testing.T, req *http.Request, body []byte, hops []hopSpec) []multisigHop {
	t.Helper()
	origin := make([]hopSpec, len(hops))
	for i, h := range hops {
		origin[i] = h.inOriginForm()
	}
	return signHopsOn(t, req, body, origin)
}

// memberForm is one way a chain's hops write their Signature-Agent members: the
// suffix its refused rows carry, the suffix its accepted controls carry, the hop
// signer, and the member value a hand-signed hop writes for an origin.
type memberForm struct {
	suffix, control string
	signHops        func(t *testing.T, req *http.Request, body []byte, hops []hopSpec) []multisigHop
	member          func(origin string) string
}

var (
	// originMembers writes each member as its bare origin (hopSpec.inOriginForm).
	originMembers = memberForm{
		control: "_origin_form", signHops: signHopsInOriginForm, member: func(o string) string { return o },
	}
	// keyDirectoryMembers writes each member as the well-known key directory URL,
	// the form the Go signers send.
	keyDirectoryMembers = memberForm{
		suffix: "_key_directory_url", signHops: signHopsOn, member: keyDirectoryURL,
	}
)

// tamperDerivation names a refused row, the accepted row it is the control of, and
// the columns the one change between them touches.
type tamperDerivation struct {
	row, control string
	columns      []string
}

// derive is the row named row: the accepted chain named control, with change applied,
// which touches exactly columns. The derivation it returns lets the emitter hold the row
// to its control (requireDerivedFromControls).
func (m msFixture) derive(row, control string, columns []string, change func(*multisigChainVector)) (
	multisigChainVector, tamperDerivation,
) {
	m.t.Helper()
	c, ok := m.controls[control]
	if !ok {
		m.t.Fatalf("%s: no control %s", row, control)
	}
	c.Name = row
	change(&c)
	return c, tamperDerivation{row: row, control: control, columns: columns}
}

// withoutControl is v, a refused row that has no accepted control: a chain built with its
// fault, or a dependency row whose chain without the change is refused too. It records v's
// name, so the emitter tells v from a row a derivation must hold to its control
// (requireEveryRefusalAccountedFor).
func (m msFixture) withoutControl(v multisigChainVector) multisigChainVector {
	m.uncontrolled[v.Name] = true
	return v
}

// memberFormNegatives are the refused chains whose check sits past the member
// rule, each derived from its accepted control by one declared change:
// sig1's bytes corrupted (independent, and under a covering sig2), sig2's member
// repointed at another directory after signing, and a chain signed over an EMPTY
// Authorization that is then missing it, or carries a second line beside it in
// another spelling. A broker signature that covers the AGENT's member, resolved in
// the agent's directory where the broker's key is not published, is signed by hand:
// it differs from its control, the independent pair, in its Signature-Input and its
// signature. Each is emitted in both member forms: over bare origins, so a reader
// that has not moved to WG-01 reaches the check each row tests, and over the
// well-known URL, so the check is pinned behind the member the Go signers send. The
// derivations returned let the emitter hold each row to its control
// (requireDerivedFromControls).
func (m msFixture) memberFormNegatives(form memberForm) ([]multisigChainVector, []tamperDerivation) {
	m.t.Helper()
	var derived []tamperDerivation
	derive := func(name, control string, columns []string, change func(*multisigChainVector)) multisigChainVector {
		row, d := m.derive(name+form.suffix, control+form.control, columns, change)
		derived = append(derived, d)
		return row
	}
	tamperedIndep := derive("tampered_first_independent", "positive_independent_two", []string{"signature"},
		func(v *multisigChainVector) { v.Signature = CorruptFirstMemberForTest(v.Signature) })
	tamperedCov := derive("tampered_first_covered", "positive_covering_two", []string{"signature"},
		func(v *multisigChainVector) { v.Signature = CorruptFirstMemberForTest(v.Signature) })
	repointed := derive("repointed_second_member", "positive_independent_two", []string{"signature_agent"},
		func(v *multisigChainVector) {
			v.SignatureAgent = strings.Replace(v.SignatureAgent, m.broker.directory, "https://evil.example", 1)
		})
	absent := derive("absent_authorization_two", "positive_covering_two_empty_authorization",
		[]string{"omit_headers"}, func(v *multisigChainVector) { v.OmitHeaders = []string{"Authorization"} })
	dup := derive("duplicate_authorization_two", "positive_covering_two_empty_authorization",
		[]string{"extra_headers"}, func(v *multisigChainVector) {
			v.ExtraHeaders = map[string]string{"Authorization": "Bearer unsigned-token"}
		})
	wrong := m.wrongDirectoryMember(form)
	derived = append(derived, tamperDerivation{
		row: wrong.Name, control: "positive_independent_two" + form.control,
		columns: []string{"signature_input", "signature"},
	})
	return []multisigChainVector{tamperedIndep, tamperedCov, repointed, wrong, absent, dup}, derived
}

// wrongDirectoryMember is a broker signature that covers the AGENT's member, signed
// by hand after the agent's signature, in form.
func (m msFixture) wrongDirectoryMember(form memberForm) multisigChainVector {
	m.t.Helper()
	req := msRequest(m.t, []string{msAuth})
	recs := form.signHops(m.t, req, m.body, []hopSpec{m.agent})
	covered := append(plainComponents(requiredCoveredComponents...), signatureAgentComponent("sig1"))
	recs = append(recs, signHopByHand(m.t, req, handHop{
		signer: m.broker, label: "sig2", covered: covered,
		memberHeader: signatureAgentMember("sig2", form.member(m.broker.directory)),
	}))
	return mkMultisigVector("wrong_directory_member"+form.suffix, req, recs, m.body, 0)
}

// oracleColumns are the columns the oracle fills in, which a refused row differs from
// its accepted control in by being refused, beside its name.
var oracleColumns = []string{
	"name", "outcome", "expected_keyids", "expected_directories", "expected_accept_signature",
}

// requireDerivedFromControls holds each derived row of rows to its control: the
// control is accepted, and the row is derived from it as requireDerivation says.
func requireDerivedFromControls(t *testing.T, rows []multisigChainVector, derived []tamperDerivation) {
	t.Helper()
	byName := make(map[string]map[string]any, len(rows))
	outcomes := make(map[string]string, len(rows))
	for _, r := range rows {
		byName[r.Name] = columnsOf(t, r)
		outcomes[r.Name] = r.Outcome
	}
	for _, d := range derived {
		row, control := byName[d.row], byName[d.control]
		if row == nil || control == nil {
			t.Fatalf("%s: the row or its control %s is not in the corpus", d.row, d.control)
		}
		if outcomes[d.control] != vectorio.Accepted {
			t.Fatalf("%s: its control %s is %q, not accepted", d.row, d.control, outcomes[d.control])
		}
		requireDerivation(t, d, row, control, outcomes[d.row])
	}
}

// requireEveryRefusalAccountedFor holds each refused row of rows to one of two kinds: a row
// derived from its accepted control, which derived declares, or a row marked as having
// none, which uncontrolled names (msFixture.withoutControl). A refused row of neither kind
// or of both fails, and so does a mark that names no refused row.
func requireEveryRefusalAccountedFor(
	t *testing.T,
	rows []multisigChainVector,
	derived []tamperDerivation,
	uncontrolled map[string]bool,
) {
	t.Helper()
	declared := make(map[string]bool, len(derived))
	for _, d := range derived {
		declared[d.row] = true
	}
	refused := make(map[string]bool, len(rows))
	for _, r := range rows {
		token, err := vectorio.RefusalOf(r.Outcome)
		if err != nil {
			t.Fatal(err)
		}
		if token == "" {
			continue
		}
		refused[r.Name] = true
		if declared[r.Name] == uncontrolled[r.Name] {
			t.Fatalf("%s is refused, and is derived from a control: %v; marked as having none: %v. "+
				"It must be one of the two", r.Name, declared[r.Name], uncontrolled[r.Name])
		}
	}
	for name := range uncontrolled {
		if !refused[name] {
			t.Fatalf("%s is marked as having no control, but no refused row of the corpus has that name", name)
		}
	}
}

// requireDerivation holds row, derived from control as d says, to its one change:
// every column d declares is a column a multisig row has, the row differs from the
// control as requireOneChange says, and the row is refused.
func requireDerivation(t *testing.T, d tamperDerivation, row, control map[string]any, outcome string) {
	t.Helper()
	known := multisigColumns()
	for _, c := range d.columns {
		if !slices.Contains(known, c) {
			t.Fatalf("%s declares %s, which a multisig row does not have", d.row, c)
		}
	}
	requireOneChange(t, d, row, control)
	if token, err := vectorio.RefusalOf(outcome); err != nil || token == "" {
		t.Fatalf("%s is %q, not refused", d.row, outcome)
	}
}

// multisigColumns are the columns a multisig-chain row can carry: the json name of
// every field of multisigChainVector, the fields of its embedded vectorWire among them.
func multisigColumns() []string {
	var out []string
	for _, f := range reflect.VisibleFields(reflect.TypeFor[multisigChainVector]()) {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if f.Anonymous || name == "" || name == "-" {
			continue
		}
		out = append(out, name)
	}
	return out
}

// requireOneChange holds row, derived as d says, to differing from control in every
// column d declares and in no other but those the oracle fills in. A declared column
// is compared even where neither row writes it, so a change that leaves it empty
// fails as no change.
func requireOneChange(t *testing.T, d tamperDerivation, row, control map[string]any) {
	t.Helper()
	columns := slices.Concat(slices.Collect(maps.Keys(union(row, control))), d.columns)
	slices.Sort(columns)
	for _, k := range slices.Compact(columns) {
		changed := !reflect.DeepEqual(row[k], control[k])
		declared := slices.Contains(d.columns, k)
		if declared != changed && (declared || !slices.Contains(oracleColumns, k)) {
			t.Fatalf("%s: column %s changed from its control %s: %v; the one change declares %v",
				d.row, k, d.control, changed, d.columns)
		}
	}
}

// columnsOf is v's columns as the corpus writes them.
func columnsOf(t *testing.T, v multisigChainVector) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var columns map[string]any
	if err := json.Unmarshal(raw, &columns); err != nil {
		t.Fatal(err)
	}
	return columns
}

// union is the set of the keys of a and b, with a's values.
func union(a, b map[string]any) map[string]any {
	out := maps.Clone(a)
	for k, v := range b {
		if _, ok := out[k]; !ok {
			out[k] = v
		}
	}
	return out
}
