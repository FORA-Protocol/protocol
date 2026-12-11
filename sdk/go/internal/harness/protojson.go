package harness

import (
	"encoding/json"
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

// ProtoJSONValue is m as ProtoJSON renders it, decoded into a JSON value (a
// map[string]any for a message), so a test can change one member before it serves or
// records the document.
func ProtoJSONValue(m proto.Message) any {
	var v any
	if err := json.Unmarshal(ProtoJSON(m), &v); err != nil {
		panic(fmt.Sprintf("harness: parse rendered %T: %v", m, err))
	}
	return v
}
