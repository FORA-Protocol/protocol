package resolvers

// The read of a Web Bot Auth key directory. fetchWBAFile is the one directory read that
// WBAKeyResolver and CachedOfferKeyResolver share.

import (
	"context"
	"fmt"
	"net/http"

	"google.golang.org/protobuf/encoding/protojson"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// fetchWBAFile GETs the key directory URL dir through client, with no redirect, and
// decodes the WBAFile leniently: an unknown member is a newer minor version, not a
// reason to stop verifying. The media type must be WBADirectoryMediaType. The file
// returned lists every key the directory lists: a response signature, present or not,
// is not read. Any failure wraps ErrDirectoryUnavailable, together with
// ErrDocumentNotFound for a 404, ErrRedirectRefused for any 3xx and ErrMediaTypeRefused
// for the wrong media type; a body that does not decode wraps it alone. It is the one
// read of a directory the WBA resolver (readWBADirectory) and the domain-keyed
// offer-key resolver (CachedOfferKeyResolver) share, so the two never drift.
func fetchWBAFile(ctx context.Context, client *http.Client, dir string) (*forav1.WBAFile, error) {
	f, err := fetchDocumentNoRedirect(ctx, client, dir)
	if err != nil {
		return nil, err
	}
	if f.mediaType != WBADirectoryMediaType {
		return nil, fmt.Errorf(
			"%w: %w: %s was served as %q",
			ErrDirectoryUnavailable,
			ErrMediaTypeRefused,
			f.url,
			f.mediaType,
		)
	}
	var file forav1.WBAFile
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(f.body, &file); err != nil {
		return nil, fmt.Errorf("%w: decode: %w", ErrDirectoryUnavailable, err)
	}
	return &file, nil
}
