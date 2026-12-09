package resolvers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// fetchManifest is the one fetch of host's /.well-known/fora.json, which every face
// that reads a manifest goes through: ReadManifest, the endpoint resolver, the
// registration-requirements reader and DiscoverIssuer. It builds the https URL from
// host, and follows no redirect: profile 1.1 reads no fora.json through one, so any
// 3xx is ErrRedirectRefused.
func fetchManifest(ctx context.Context, client *http.Client, host string) (fetchedDocument, error) {
	return fetchDocumentNoRedirect(ctx, client, "https://"+host+helpers.WellKnownPath)
}

// manifestMembers are the members of a fora.json as served, raw, from the one lenient
// read every face that routes by the document shares (readManifestMembers). Each face
// reads only its own: the generated fields through decodeMembers, and the members the
// registration-requirements face reads raw, because data_schema must stay the bytes
// that were served.
type manifestMembers map[string]json.RawMessage

// readManifestMembers is the lenient read of host's fora.json that the faces which
// route by it share: fetchManifest, then the body as a JSON object, then its ver
// through helpers.CheckWellKnownManifestVersion, before any other member is read. It
// checks no media type. A body that is not a JSON object is ErrDirectoryUnavailable,
// a failure the next fetch may not repeat; a ver the gate refuses wraps
// ErrManifestVersionRefused, a verdict.
//
// The members come back raw, as served, and each face reads only its own: a typed
// decode of the whole document would make every face fail on a member only one of
// them reads, and a decode failure is classified as a transport failure, so one
// off-spec member would become an endless retry. A ver that is not a JSON string is
// read as absent (manifestVer), the answer Python and TypeScript give.
func readManifestMembers(ctx context.Context, client *http.Client, host string) (manifestMembers, error) {
	f, err := fetchManifest(ctx, client, host)
	if err != nil {
		return nil, fmt.Errorf("resolvers: well-known: %w", err)
	}
	var members manifestMembers
	if err := json.Unmarshal(f.body, &members); err != nil {
		return nil, fmt.Errorf("resolvers: well-known decode: %w: %w", ErrDirectoryUnavailable, err)
	}
	if err := helpers.CheckWellKnownManifestVersion(manifestVer(members["ver"])); err != nil {
		return nil, fmt.Errorf("resolvers: %w", err)
	}
	return members, nil
}

// decodeMembers decodes the members of a document into msg, a generated message, one
// member at a time, and returns msg. A member that does not decode as its field is
// left out, so it is absent, as it is to the faces that read members raw; a member the
// message does not know is ignored. The names are protojson's: the proto name or its
// JSON name, never another spelling.
func decodeMembers[M proto.Message](members map[string]json.RawMessage, msg M) M {
	for name, raw := range members {
		one, err := json.Marshal(map[string]json.RawMessage{name: raw})
		if err != nil {
			continue
		}
		member := msg.ProtoReflect().New().Interface()
		if (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(one, member) == nil {
			proto.Merge(msg, member)
		}
	}
	return msg
}
