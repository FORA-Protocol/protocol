package connectserver_test

// The signed and unsigned discovery requests that the tests send as raw HTTP.

import (
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"google.golang.org/protobuf/encoding/protojson"
)

const discoverProcedure = "/fora.v1.ExchangeService/DiscoverResources"

// sigWindow is the created and expires time of a signature, in Unix seconds.
type sigWindow struct{ created, expires int64 }

func discoverBody(t *testing.T) []byte {
	t.Helper()
	raw, err := protojson.Marshal(&forav1.ResourceQuery{Ver: helpers.ProtocolVersion})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
