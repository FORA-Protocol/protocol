package resolvers

// The read of a Web Bot Auth key directory: fetchWBAFile is the one directory read
// that WBAKeyResolver and CachedOfferKeyResolver share, and ReadWBADirectory reads a
// directory the same way.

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
// returned lists every key the directory lists, whether or not the response that
// served it is signed: WG-01 Appendix B.1 lets a verifier use a key it resolved
// from the directory itself whether or not the response carries valid proof. A
// request signature covers the Signature-Agent member that names this directory, an
// offer names the Exchange and an acceptance the requester whose directory holds its
// key, and TLS authenticates the host the directory is fetched from, so a directory
// gains nothing by listing a key it does not hold. Neither the response
// signature nor its Content-Digest is consulted; helpers.VerifyDirectoryResponse
// checks them for a caller that keeps the response as proof. Any failure wraps
// ErrDirectoryUnavailable, together with ErrDocumentNotFound for a 404,
// ErrRedirectRefused for any 3xx and ErrMediaTypeRefused for the wrong media type;
// a body that does not decode wraps it alone. It is the one read of a directory
// WBAKeyResolver.fetchDirectory and the domain-keyed offer-key resolver
// (CachedOfferKeyResolver) share, so the two never drift.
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
