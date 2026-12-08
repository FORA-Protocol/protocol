package harness

import (
	"fmt"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// ProtoJSON is m as protojson under the proto field names (snake_case), the shape the
// protocol serves a document in: a key directory, a revocation list, a manifest. It
// panics when m cannot be marshaled, which a message a test builds always can.
func ProtoJSON(m proto.Message) []byte {
	raw, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(m)
	if err != nil {
		panic(fmt.Sprintf("harness: render %T as protojson: %v", m, err))
	}
	return raw
}
