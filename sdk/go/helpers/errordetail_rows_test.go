package helpers

// The rows of the error-detail corpus, which its emitter writes and its replay reads.

import (
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// errorDetailVector is one ErrorDetail case: the field projection a reader MUST
// extract (domain, message, metadata, and the typed reason as its oneof json key
// + enum NAME), plus wire_json — the canonical proto-JSON object all three SDKs
// parse. metadata is null when the detail carries none; reason_field/reason_enum
// are "" when no typed reason is set.
type errorDetailVector struct {
	Name        string            `json:"name"`
	Domain      string            `json:"domain"`
	Message     string            `json:"message"`
	Metadata    map[string]string `json:"metadata"`
	ReasonField string            `json:"reason_field"`
	ReasonEnum  string            `json:"reason_enum"`
	// FieldErrors is the RegistrationFailure per-member detail, null on every
	// vector that carries none. It is projected separately from wire_json because
	// the construct-side replays feed it BACK to the builder (the one builder that
	// takes more than a reason), and the read-side replays assert a reader
	// extracts it — the same double duty metadata already does.
	FieldErrors []errorDetailFieldError `json:"field_errors"`
	WireJSON    any                     `json:"wire_json"`
	// Outcome is always "accepted": the operation refuses no row of this list.
	Outcome string `json:"outcome"`
}

// errorDetailFieldError is the projection of one RegistrationFieldError.
type errorDetailFieldError struct {
	Path  string `json:"path"`
	Error string `json:"error"`
}

// reasonProjection reads the active typed reason from d via the REAL
// helpers.Reason accessor and returns its proto-JSON oneof key and enum NAME
// string. Returns ("", "") when no reason is set.
func reasonProjection(d *forav1.ErrorDetail) (field, enum string) {
	field, enum, err := vectorio.ReasonProjection(d, Reason(d))
	if err != nil {
		panic("reasonProjection: " + err.Error())
	}
	return field, enum
}
