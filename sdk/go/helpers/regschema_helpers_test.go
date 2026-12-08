package helpers_test

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

func mustCompile(t *testing.T, schema string) *helpers.RegistrationSchema {
	t.Helper()
	s, v := helpers.CompileRegistrationSchema([]byte(schema))
	if v != helpers.SchemaAccepted {
		t.Fatalf("schema did not compile: %s", v)
	}
	return s
}
