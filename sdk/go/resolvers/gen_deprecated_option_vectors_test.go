package resolvers_test

// Golden-vector emitter for the deprecated scheme and port options.
//
// The readers, the two well-known faces and the offer-directory fetch keep a scheme
// option (the fetch a port option too) through 1.x. Each accepts only https's own
// values: an empty scheme or https in any letter case, an empty port or 443. Any
// other value is refused before anything is dialled, whatever client was injected, so
// no value of them reaches a plaintext peer. A row names a face, the option, the
// value and the target the face is called with, and records the option check's
// verdict in outcome: "refused:<token>" with the token the face's error carries
// (helpers.RefusalReason), or "accepted" when the face went on to request dials. What the
// recording client answers that request is no part of the row. A non-empty allow
// builds a well-known face whose allow overlay accepts that one host, the row's target,
// so the refused option is the row's one fault and an overlay that accepts the host
// does not let the option through; an empty allow builds it with no overlay.
//
// The two client rows drive the endpoint resolver and the requirements reader through
// the connect client, which reports their refusal as call_kind: not_sent, a verdict
// not to retry, rather than as an unreachable Exchange.
//
// The emitter drives the Go faces through a recording client and fails when a face's
// verdict differs from the intent in the table below. Python and TypeScript replay
// every row through their public API with their recording client. Their offer-directory
// fetch answers "no directory" for every failure of a fetch, but refuses a deprecated
// option when it is built, so its refused rows are compared by token too; Go's fetcher
// refuses the option on each fetch.
//
// It only compares (it asserts the committed file matches a fresh emit); a mismatch leaves
// a .got file beside the corpus (vectorio.Check). TEST INFRASTRUCTURE.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/recorder"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// deprecatedOptionVector is one row.
type deprecatedOptionVector struct {
	Name     string `json:"name"`
	Face     string `json:"face"`
	Option   string `json:"option"`
	Value    string `json:"value"`
	Target   string `json:"target"`
	Allow    string `json:"allow"`
	Dials    string `json:"dials"`
	CallKind string `json:"call_kind"`
	Outcome  string `json:"outcome"`
}

// The two faces that drive a well-known face through the connect client; every other
// row names a host face (hostFaces).
const (
	faceReportUsage = "client_report_usage"
	faceRegister    = "client_register"
)

const (
	optExchange     = "exchange.example"
	optDirectoryURL = "https://" + optExchange + resolvers.WBADirectoryPath
)

// The values each option accepts, and values it refuses with their tokens.
var (
	acceptedSchemes = []string{"", "https", "HTTPS"}
	refusedSchemes  = []string{"http", "HTTP", "ftp"}
	acceptedPorts   = []string{"", "443"}
	refusedPorts    = []string{"80", "8443"}
)

// optionRow is one intended row: the face, the option and value, the target, the
// face's allow overlay, and the intended outcome and call kind.
type optionRow struct {
	face, option, value, target, allow, outcome, callKind string
}

// allowOnly is the allow overlay of a row whose allow is non-empty: it accepts that one
// host and rejects every other.
func allowOnly(host string) func(string) bool {
	return func(h string) bool { return h == host }
}

// clientFaces calls each client face the way a caller would, with the well-known face
// options a row sets, and returns the client's error.
var clientFaces = map[string]func(ctx context.Context, target string, o faceOptions) error{
	faceReportUsage: func(ctx context.Context, target string, o faceOptions) error {
		c := foraconnect.NewClient("https://home.example",
			foraconnect.WithEndpointResolver(resolvers.NewWellKnownEndpointResolver(o.wellKnown())))
		_, err := c.ReportUsage(ctx, &forav1.UsageReport{Exchange: target})
		return err
	},
	faceRegister: func(ctx context.Context, target string, o faceOptions) error {
		c := foraconnect.NewClient("https://home.example",
			foraconnect.WithRegistrationRequirements(resolvers.NewWellKnownRequirementsReader(o.wellKnown())))
		_, err := c.Register(ctx, &forav1.RegisterRequest{Exchange: target})
		return err
	},
}

// exerciseOption calls the row's face with its option set to its value through client,
// and returns the face's error.
func exerciseOption(ctx context.Context, r optionRow, client *http.Client) error {
	o := faceOptions{client: client, scheme: r.value}
	if r.option == "port" {
		o.scheme, o.port = "", r.value
	}
	if r.allow != "" {
		o.allow = allowOnly(r.allow)
	}
	if face, ok := clientFaces[r.face]; ok {
		return face(ctx, r.target, o)
	}
	face, ok := hostFaces[r.face]
	if !ok {
		return fmt.Errorf("unknown face %q", r.face)
	}
	return face(ctx, r.target, o)
}

// callKind is the connect client's classification of err, or "" for a face that is
// not the client.
func callKind(err error) string {
	var cerr *foraconnect.CallError
	if errors.As(err, &cerr) {
		return cerr.Kind.String()
	}
	return ""
}

// intendedOptionRows is the table the emitter holds the Go faces to.
func intendedOptionRows() []optionRow {
	schemeFaces := []string{
		faceManifestReader, faceDirectoryReader, faceEndpointResolver, faceRequirements,
		faceOfferDirectory,
	}
	rows := make([]optionRow, 0, len(schemeFaces)*6+9)
	for _, face := range schemeFaces {
		for _, v := range acceptedSchemes {
			rows = append(rows, optionRow{face, "scheme", v, optExchange, "", "accepted", ""})
		}
		for _, v := range refusedSchemes {
			rows = append(rows, optionRow{face, "scheme", v, optExchange, "", "refused:scheme_refused", ""})
		}
	}
	for _, v := range acceptedPorts {
		rows = append(rows, optionRow{faceOfferDirectory, "port", v, optExchange, "", "accepted", ""})
	}
	for _, v := range refusedPorts {
		rows = append(rows, optionRow{faceOfferDirectory, "port", v, optExchange, "", "refused:port_refused", ""})
	}
	rows = append(rows,
		// A full URL carries its own scheme, so the directory reader does not read the
		// option for it.
		optionRow{faceDirectoryReader, "scheme", "http", optDirectoryURL, "", "accepted", ""},
		// The allow overlay accepts the target, so the refused scheme is the one fault: an
		// overlay that accepts a host does not let a refused scheme through.
		optionRow{faceEndpointResolver, "scheme", "http", optExchange, optExchange, "refused:scheme_refused", ""},
		optionRow{faceRequirements, "scheme", "http", optExchange, optExchange, "refused:scheme_refused", ""},
		optionRow{faceReportUsage, "scheme", "http", optExchange, "", "refused:scheme_refused", "not_sent"},
		optionRow{faceRegister, "scheme", "http", optExchange, "", "refused:scheme_refused", "not_sent"},
	)
	return rows
}

// optionRowName is the row key: face/option/value, with the target's form when it is a
// URL, and "allowed" when an allow overlay accepts the host.
func optionRowName(r optionRow) string {
	value := r.value
	if value == "" {
		value = "empty"
	}
	name := r.face + "/" + r.option + "/" + value
	if strings.Contains(r.target, "://") {
		name += "/full_url"
	}
	if r.allow != "" {
		name += "/allowed"
	}
	return name
}

// buildDeprecatedOptionVectors drives every row and checks it against the intent.
func buildDeprecatedOptionVectors(t *testing.T) []deprecatedOptionVector {
	t.Helper()
	rows := intendedOptionRows()
	out := make([]deprecatedOptionVector, 0, len(rows))
	for _, r := range rows {
		rec := &recorder.Transport{Answer: emptyDirectory}
		err := exerciseOption(context.Background(), r, &http.Client{Transport: rec})
		urls := rec.URLs()
		v := deprecatedOptionVector{
			Name: optionRowName(r), Face: r.face, Option: r.option, Value: r.value, Target: r.target,
			Allow: r.allow, CallKind: callKind(err), Outcome: vectorio.Outcome(helpers.RefusalReason(err)),
		}
		switch {
		case v.Outcome != vectorio.Accepted && len(urls) != 0:
			t.Fatalf("%s: refused, yet dialled %v", v.Name, urls)
		case v.Outcome == vectorio.Accepted && len(urls) != 1:
			t.Fatalf("%s: accepted, but dialled %v; want exactly one request", v.Name, urls)
		case v.Outcome == vectorio.Accepted:
			v.Dials = urls[0]
		}
		if v.Outcome != r.outcome || v.CallKind != r.callKind {
			t.Fatalf("%s: the Go oracle gave %q (call kind %q), intended %q (%q); err=%v",
				v.Name, v.Outcome, v.CallKind, r.outcome, r.callKind, err)
		}
		out = append(out, v)
	}
	return out
}

// TestGenerateDeprecatedOptionVectors emits the deprecated-option corpus.
func TestGenerateDeprecatedOptionVectors(t *testing.T) {
	doc := map[string]any{"vectors": buildDeprecatedOptionVectors(t)}
	vectorio.Require(t, filepath.Join("testdata", "deprecated-option-vectors.json"), doc)
}
