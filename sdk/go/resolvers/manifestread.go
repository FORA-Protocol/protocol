package resolvers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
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
func readManifestMembers(ctx context.Context, client *http.Client, host string) (
	fetchedDocument, map[string]json.RawMessage, error,
) {
	f, err := fetchManifest(ctx, client, host)
	if err != nil {
		return fetchedDocument{}, nil, fmt.Errorf("resolvers: well-known: %w", err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(f.body, &members); err != nil {
		return fetchedDocument{}, nil, fmt.Errorf("resolvers: well-known decode: %w: %w", ErrDirectoryUnavailable, err)
	}
	if err := helpers.CheckWellKnownManifestVersion(manifestVer(members["ver"])); err != nil {
		return fetchedDocument{}, nil, fmt.Errorf("resolvers: %w", err)
	}
	return f, members, nil
}

// lenientManifest decodes the members of a manifest into a WellKnownManifest one
// member at a time. A member that does not decode as its field is left out, so it is
// absent, as it is to the faces that read members raw; a member the message does not
// know is ignored.
func lenientManifest(members map[string]json.RawMessage) *forav1.WellKnownManifest {
	m := &forav1.WellKnownManifest{}
	for name, raw := range members {
		one, err := json.Marshal(map[string]json.RawMessage{name: raw})
		if err != nil {
			continue
		}
		var member forav1.WellKnownManifest
		if (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(one, &member) == nil {
			proto.Merge(m, &member)
		}
	}
	return m
}
