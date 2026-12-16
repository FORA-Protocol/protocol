package resolvers

// The reads of a key directory. fetchKeyDirectory is the fetch and media-type check both
// kinds share, the Web Bot Auth directory and the entitlement key directory;
// decodeKeySet is the JWK Set split every key set read shares, those two and the
// well-known key face's; and fetchWBAFile is the one Web Bot Auth directory read that
// WBAKeyResolver and CachedOfferKeyResolver share.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// fetchWBAFile GETs the key directory URL dir through client, with no redirect, and
// decodes it as a key set (decodeKeySet): the members other than keys decode leniently
// as the WBAFile, where an unknown member is a newer minor version, not a reason to stop
// verifying, and each key is decided on its own through the one JWK decoder (decodeJWK).
// A key that does not decode, such as one whose x is not a string, or that the decoder
// refuses is left out, and the directory's other keys still count. The media type must
// be WBADirectoryMediaType. The file returned lists every other key the directory lists:
// a response signature, present or not, is not read. Any failure wraps
// ErrDirectoryUnavailable, together with ErrDocumentNotFound for a 404,
// ErrRedirectRefused for any 3xx, ErrMediaTypeRefused for the wrong media type, and the
// reason document_unavailable for a body that is not a key set. It is the one read of a
// directory the WBA resolver (readWBADirectory) and the domain-keyed offer-key resolver
// (CachedOfferKeyResolver) share, so the two never drift.
func fetchWBAFile(ctx context.Context, client *http.Client, dir string) (*forav1.WBAFile, error) {
	f, err := fetchKeyDirectory(ctx, client, dir, WBADirectoryMediaType, maxWellKnownDocBytes)
	if err != nil {
		return nil, err
	}
	file := &forav1.WBAFile{}
	keys, err := decodeKeySet(f, file)
	if err != nil {
		return nil, err
	}
	for _, raw := range keys {
		if k, _, err := decodeJWK(raw); err == nil {
			file.Keys = append(file.Keys, k)
		}
	}
	return file, nil
}

// decodeKeySet splits a fetched JWK Set: it returns the keys member's entries raw, one
// at a time, for the reader to decide each key on its own, and decodes the set's other
// members into rest, leniently (an unknown member is ignored), or reads none of them when
// rest is nil. A body that is not a JSON object, a keys member that is not an array, or
// another member that does not decode as rest is ErrDirectoryUnavailable with the reason
// document_unavailable: the document is not a key set, so none of its keys counts.
func decodeKeySet(f fetchedDocument, rest proto.Message) ([]json.RawMessage, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(f.body, &members); err != nil || members == nil {
		return nil, notAKeySet(f, "", err)
	}
	var keys []json.RawMessage
	if err := json.Unmarshal(members["keys"], &keys); members["keys"] != nil && err != nil {
		return nil, notAKeySet(f, "keys", err)
	}
	if rest == nil {
		return keys, nil
	}
	delete(members, "keys")
	others, err := json.Marshal(members)
	if err == nil {
		err = (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(others, rest)
	}
	if err != nil {
		return nil, notAKeySet(f, "members", err)
	}
	return keys, nil
}

// notAKeySet is the failure of a fetched document that is not a key set: ErrDirectoryUnavailable
// with the reason document_unavailable, naming the document and, when it is one member,
// that member.
func notAKeySet(f fetchedDocument, member string, err error) error {
	if err == nil {
		err = errors.New("the body is not a JSON object")
	}
	what := "decode " + f.url
	if member != "" {
		what += " " + member
	}
	return fmt.Errorf("%w: %s: %w", ErrDirectoryUnavailable, what, documentUnavailable(err))
}

// fetchKeyDirectory is the read both kinds of key directory share: the document at url
// with no redirect and up to limit bytes (fetchDocumentNoRedirectUpTo), served as
// mediaType. Any other media type wraps ErrDirectoryUnavailable and
// ErrMediaTypeRefused; each caller decodes its own document.
func fetchKeyDirectory(ctx context.Context, client *http.Client, url, mediaType string, limit int64) (
	fetchedDocument, error,
) {
	f, err := fetchDocumentNoRedirectUpTo(ctx, client, url, limit)
	if err != nil {
		return fetchedDocument{}, err
	}
	if f.mediaType != mediaType {
		return fetchedDocument{}, fmt.Errorf("%w: %w: %s was served as %q",
			ErrDirectoryUnavailable, ErrMediaTypeRefused, f.url, f.mediaType)
	}
	return f, nil
}
