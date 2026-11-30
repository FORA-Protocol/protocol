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
// recording client answers that request is no part of the row. allow "none" builds a
// well-known face whose allow overlay rejects every host, which shows the option is
// checked first; an empty allow builds it with no overlay.
//
// The two client rows drive the endpoint resolver and the requirements reader through
// the connect client, which reports their refusal as call_kind: not_sent, a verdict
// not to retry, rather than as an unreachable Exchange.
//
// The emitter drives the Go faces through a recording client and fails when a face's
// verdict differs from the intent in the table below. Python and TypeScript replay
// every row through their public API with their recording client. Their offer-directory
// fetch answers "no directory" for every failure, so its rows are replayed as "nothing
// dialled" for a refusal; Go compares the token.
//
// Verification no-op by default (asserts the committed file matches a fresh emit);
// (re)writes under FORA_UPDATE_VECTORS=1. TEST INFRASTRUCTURE.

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

// The faces, by the name every replay maps to its own public constructor or reader.
const (
	optFaceManifest     = "manifest_reader"
	optFaceDirectory    = "wba_directory_reader"
	optFaceEndpoint     = "wellknown_endpoint_resolver"
	optFaceRequirements = "registration_requirements_reader"
	optFaceOffer        = "offer_directory_fetch"
	optFaceReportUsage  = "client_report_usage"
	optFaceRegister     = "client_register"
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

// denyAll is the allow overlay of a row whose allow is "none": it rejects every host.
func denyAll(string) bool { return false }

// optionFaces calls each face the way a caller would, with the scheme and port options
// of a row and the well-known options built from them, and returns the face's error.
var optionFaces = map[string]func(ctx context.Context, target, scheme, port string,
	wk resolvers.WellKnownOptions) error{
	optFaceManifest: func(ctx context.Context, target, scheme, _ string, wk resolvers.WellKnownOptions) error {
		_, err := resolvers.ReadManifest(ctx, target, resolvers.ReadOptions{Client: wk.HTTP, Scheme: scheme})
		return err
	},
	optFaceDirectory: func(ctx context.Context, target, scheme, _ string, wk resolvers.WellKnownOptions) error {
		_, err := resolvers.ReadWBADirectory(ctx, target, resolvers.ReadOptions{Client: wk.HTTP, Scheme: scheme})
		return err
	},
	optFaceEndpoint: func(ctx context.Context, target, _, _ string, wk resolvers.WellKnownOptions) error {
		_, err := resolvers.NewWellKnownEndpointResolver(wk).ResolveEndpoint(ctx, target)
		return err
	},
	optFaceRequirements: func(ctx context.Context, target, _, _ string, wk resolvers.WellKnownOptions) error {
		_, err := resolvers.NewWellKnownRequirementsReader(wk).ResolveRegistrationRequirements(ctx, target)
		return err
	},
	optFaceOffer: func(ctx context.Context, target, scheme, port string, wk resolvers.WellKnownOptions) error {
		_, err := resolvers.NewWBADirectoryFetcher(wk.HTTP, scheme, port)(ctx, target)
		return err
	},
	optFaceReportUsage: func(ctx context.Context, target, _, _ string, wk resolvers.WellKnownOptions) error {
		c := foraconnect.NewClient("https://home.example",
			foraconnect.WithEndpointResolver(resolvers.NewWellKnownEndpointResolver(wk)))
		_, err := c.ReportUsage(ctx, &forav1.UsageReport{Exchange: target})
		return err
	},
	optFaceRegister: func(ctx context.Context, target, _, _ string, wk resolvers.WellKnownOptions) error {
		c := foraconnect.NewClient("https://home.example",
			foraconnect.WithRegistrationRequirements(resolvers.NewWellKnownRequirementsReader(wk)))
		_, err := c.Register(ctx, &forav1.RegisterRequest{Exchange: target})
		return err
	},
}

// exerciseOption calls the row's face with its option set to its value through client,
// and returns the face's error.
func exerciseOption(ctx context.Context, r optionRow, client *http.Client) error {
	scheme, port := r.value, ""
	if r.option == "port" {
		scheme, port = "", r.value
	}
	wk := resolvers.WellKnownOptions{HTTP: client, Scheme: scheme}
	if r.allow == "none" {
		wk.Allow = denyAll
	}
	face, ok := optionFaces[r.face]
	if !ok {
		return fmt.Errorf("unknown face %q", r.face)
	}
	return face(ctx, r.target, scheme, port, wk)
}

// optionOutcome renders the option check's verdict: the token of a refusal, or
// accepted when the face reported none.
func optionOutcome(err error) string {
	if reason := helpers.RefusalReason(err); reason != "" {
		return "refused:" + reason
	}
	return "accepted"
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
	schemeFaces := []string{optFaceManifest, optFaceDirectory, optFaceEndpoint, optFaceRequirements, optFaceOffer}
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
		rows = append(rows, optionRow{optFaceOffer, "port", v, optExchange, "", "accepted", ""})
	}
	for _, v := range refusedPorts {
		rows = append(rows, optionRow{optFaceOffer, "port", v, optExchange, "", "refused:port_refused", ""})
	}
	rows = append(rows,
		// A full URL carries its own scheme, so the directory reader does not read the
		// option for it.
		optionRow{optFaceDirectory, "scheme", "http", optDirectoryURL, "", "accepted", ""},
		// The option is checked before the allow overlay, so a host the overlay rejects
		// is refused for the scheme.
		optionRow{optFaceEndpoint, "scheme", "http", optExchange, "none", "refused:scheme_refused", ""},
		optionRow{optFaceRequirements, "scheme", "http", optExchange, "none", "refused:scheme_refused", ""},
		optionRow{optFaceReportUsage, "scheme", "http", optExchange, "", "refused:scheme_refused", "not_sent"},
		optionRow{optFaceRegister, "scheme", "http", optExchange, "", "refused:scheme_refused", "not_sent"},
	)
	return rows
}

// optionRowName is the row key: face/option/value, with the target's form when it is a
// URL, and "disallowed" when the allow overlay rejects the host.
func optionRowName(r optionRow) string {
	value := r.value
	if value == "" {
		value = "empty"
	}
	name := r.face + "/" + r.option + "/" + value
	if strings.Contains(r.target, "://") {
		name += "/full_url"
	}
	if r.allow == "none" {
		name += "/disallowed"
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
			Allow: r.allow, CallKind: callKind(err), Outcome: optionOutcome(err),
		}
		switch {
		case v.Outcome != "accepted" && len(urls) != 0:
			t.Fatalf("%s: refused, yet dialled %v", v.Name, urls)
		case v.Outcome == "accepted" && len(urls) != 1:
			t.Fatalf("%s: accepted, but dialled %v; want exactly one request", v.Name, urls)
		case v.Outcome == "accepted":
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
	resolvers.EmitOrCheck(t, filepath.Join("testdata", "deprecated-option-vectors.json"), doc)
}
