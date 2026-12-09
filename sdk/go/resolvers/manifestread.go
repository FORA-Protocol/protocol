package resolvers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// fetchManifest is the one fetch of host's /.well-known/fora.json, which every face
// that reads a manifest goes through: ReadManifest, the endpoint resolver, the
// registration-requirements reader and DiscoverIssuer. It reads the document at
// host's origin (Host.Origin), so the URL names only the parsed host, and follows no
// redirect: profile 1.1 reads no fora.json through one, so any 3xx is
// ErrRedirectRefused.
func fetchManifest(ctx context.Context, client *http.Client, host helpers.Host) (fetchedDocument, error) {
	return fetchDocumentNoRedirect(ctx, client, host.Origin()+helpers.WellKnownPath)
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
func readManifestMembers(ctx context.Context, client *http.Client, host helpers.Host) (manifestMembers, error) {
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
// field at a time, and returns msg. A field whose members do not decode is left out,
// so it is absent, as it is to the faces that read members raw; a member the message
// does not know is ignored. The names are protojson's: the proto name or its JSON
// name, never another spelling. A field a document carries under both names is
// decoded from both together, so protojson refuses it as a duplicate field, as it
// refuses the whole document, and the field is absent whichever order the members
// come in.
func decodeMembers[M proto.Message](members map[string]json.RawMessage, msg M) M {
	fields := msg.ProtoReflect().Descriptor().Fields()
	byField := map[protoreflect.FieldNumber]map[string]json.RawMessage{}
	for name, raw := range members {
		fd := fields.ByJSONName(name)
		if fd == nil {
			fd = fields.ByName(protoreflect.Name(name))
		}
		if fd == nil {
			continue
		}
		if byField[fd.Number()] == nil {
			byField[fd.Number()] = map[string]json.RawMessage{}
		}
		byField[fd.Number()][name] = raw
	}
	for _, spelled := range byField {
		one, err := json.Marshal(spelled)
		if err != nil {
			continue
		}
		field := msg.ProtoReflect().New().Interface()
		if protojson.Unmarshal(one, field) == nil {
			proto.Merge(msg, field)
		}
	}
	return msg
}
