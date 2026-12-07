package resolvers

// The read of a Web Bot Auth key directory and the check of which of the keys it lists
// signed the response that served it. fetchWBAFile is the one directory read that
// WBAKeyResolver and CachedOfferKeyResolver share; ReadWBADirectory applies the same
// check to the document it reads.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/urlref"
)

// fetchWBAFile GETs the key directory URL dir through client, with no redirect, and
// decodes the WBAFile leniently: an unknown member is a newer minor version, not a
// reason to stop verifying. The media type must be WBADirectoryMediaType. The file
// returned lists only the keys that signed the response (signedDirectoryKeys), so
// no caller can hand out a key the directory did not sign for. Any failure wraps
// ErrDirectoryUnavailable, together with ErrDocumentNotFound for a 404,
// ErrRedirectRefused for any 3xx, ErrMediaTypeRefused for the wrong media type, and
// helpers.ErrDirectoryResponseUnsigned for a response whose signatures cannot be
// checked; a body that does not decode wraps it alone. It is the one read of a
// directory WBAKeyResolver.fetchDirectory and the domain-keyed offer-key resolver
// (CachedOfferKeyResolver) share, so the two never drift.
//
// now is the clock the response signatures' windows are judged against.
func fetchWBAFile(ctx context.Context, client *http.Client, dir string, now time.Time) (*forav1.WBAFile, error) {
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
	signed, err := signedDirectoryKeys(f, &file, now)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDirectoryUnavailable, err)
	}
	return signed, nil
}

// signedDirectoryKeys returns a copy of file listing only the keys whose response
// signature verifies, checked against the authority f was fetched from. A key that
// is not an Ed25519 key cannot sign and is dropped with the rest. The error is a
// response listing keys that cannot be checked at all: a Content-Digest that does
// not match the body, or no response signature. Either way it wraps
// helpers.ErrDirectoryResponseUnsigned, as the Python and TypeScript readers report
// it, with helpers.ErrDigestMismatch kept for the first. A directory listing no key
// has nothing to sign and is returned as it is.
func signedDirectoryKeys(f fetchedDocument, file *forav1.WBAFile, now time.Time) (*forav1.WBAFile, error) {
	if len(file.GetKeys()) == 0 {
		return file, nil // nothing listed, so nothing to have signed
	}
	authority, err := requestAuthority(f.url)
	if err != nil {
		return nil, err
	}
	pubs := make([]ed25519.PublicKey, 0, len(file.GetKeys()))
	for _, k := range file.GetKeys() {
		if pub, perr := wbaPublicKey(k); perr == nil {
			pubs = append(pubs, pub)
		}
	}
	verified, err := helpers.VerifyDirectoryResponse(authority, f.header, f.body, pubs, now)
	if err != nil {
		if !errors.Is(err, helpers.ErrDirectoryResponseUnsigned) {
			err = fmt.Errorf("%w: %w", helpers.ErrDirectoryResponseUnsigned, err)
		}
		return nil, err
	}
	out := proto.Clone(file).(*forav1.WBAFile)
	out.Keys = out.Keys[:0]
	for _, k := range file.GetKeys() {
		if keyVerified(k, verified) {
			out.Keys = append(out.Keys, k)
		}
	}
	return out, nil
}

// keyVerified reports whether k is an Ed25519 key whose thumbprint is among the verified.
func keyVerified(k *forav1.JsonWebKey, verified map[string]bool) bool {
	pub, err := wbaPublicKey(k)
	if err != nil {
		return false
	}
	tp, err := helpers.Thumbprint(pub)
	return err == nil && verified[tp]
}

// requestAuthority is the RFC 9421 @authority of a fetch of rawURL: the host,
// lowercased, with the port only when it is not the scheme's default.
func requestAuthority(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%w: cannot derive the authority of %q", ErrDirectoryUnavailable, rawURL)
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port == "" || urlref.DefaultPort(u.Scheme, port) {
		return host, nil
	}
	return host + ":" + port, nil
}
