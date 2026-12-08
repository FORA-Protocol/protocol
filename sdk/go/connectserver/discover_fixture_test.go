package connectserver_test

// The signed and unsigned discovery requests that the tests send as raw HTTP.

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"google.golang.org/protobuf/encoding/protojson"
)

const discoverProcedure = "/fora.v1.ExchangeService/DiscoverResources"

// sigWindow is the created and expires time of a signature, in Unix seconds.
type sigWindow struct{ created, expires int64 }

func discoverBody(t *testing.T) []byte {
	t.Helper()
	query := stack.ValidQuery()
	query.Ver = helpers.ProtocolVersion
	raw, err := protojson.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
