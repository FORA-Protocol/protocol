package resolvers

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// The documents the protocol defines are served over plain HTTPS rather than
// answered over RPC: the well-known manifest (/.well-known/fora.json), the WBA key
// directory, the key revocation list a directory points to, and the license
// document a License.uri names. This file is the one place each of them is
// fetched and decoded.
//
// Two faces read them, and they share everything up to the decision of how strict
// to be. The public readers (ReadManifest, ReadWBADirectory, ReadRevocationList,
// ReadLicenseDocument) check what a party publishes: the media type, the strict
// contract of the message and, for a license document, the digest. The resolvers
// read the same documents to route and to verify, and skip the strict check: a
// reader that must accept a newer protocol version cannot refuse a field it does
// not know.
//
// A key directory is read under the Web Bot Auth profile by both faces: it is
// fetched with no redirect (any 3xx is ErrRedirectRefused), must be served as
// application/http-message-signatures-directory+json, and its response must be
// signed by the keys it lists (helpers.VerifyDirectoryResponse). A key the
// response carries no valid signature by is never handed out. A revocation list is
// fetched with no redirect too, and so is the manifest: profile 1.1 reads no
// /.well-known/fora.json through a redirect. Only a license document read may follow
// up to five.
// Every failed read is
// ErrDirectoryUnavailable, and a 404 on any of them is also ErrDocumentNotFound.

// ManifestMediaType is the media type /.well-known/fora.json is served under.
const ManifestMediaType = "application/json"

// WBADirectoryMediaType is the media type a Web Bot Auth key directory is served
// under (WG-01 §5.5.1). Any other label, the JWK Set type
// application/jwk-set+json included, is refused.
const WBADirectoryMediaType = "application/http-message-signatures-directory+json"

// documentUnavailable reports err, a document that answered with a status the read has no
// narrower verdict for or that is not JSON, with the reason token document_unavailable.
func documentUnavailable(err error) error {
	return &helpers.RefusalError{Reason: "document_unavailable", Err: err}
}

// ErrMediaTypeRefused is returned when a document is served under a media type
// other than the one the protocol names for it. A verdict on what the party
// publishes, never worth retrying. The public readers check the manifest's and the
// key directory's label; the resolvers check the key directory's. Peer of Python
// MediaTypeRefusedError and TypeScript MediaTypeRefused.
var ErrMediaTypeRefused error = &helpers.RefusalError{
	Reason: "media_type_refused",
	Err:    errors.New("resolvers: document served under a media type the protocol does not name for it"),
}

// ErrDigestMismatch is returned by ReadLicenseDocument when the bytes served at
// License.uri do not hash to License.uri_digest. The digest is covered by the
// offer signature, so a mismatch means the document changed after the offer was
// signed, or the server answering is not the one the offer named. Peer of Python
// DigestMismatchError and TypeScript DigestMismatch.
var ErrDigestMismatch error = &helpers.RefusalError{
	Reason: "digest_mismatch",
	Err:    errors.New("resolvers: license document does not match its uri_digest"),
}

// ErrDocumentNotFound is returned, wrapped with ErrDirectoryUnavailable, when the
// server answers a document read with 404 Not Found: it serves no document at that
// address. Every document read reports it, the key directory, the manifest, the
// revocation list and the license document alike. It states what the server
// answered and no more: a document a party has yet to publish answers the same
// way, so whether the absence is final is the caller's decision. Peer of Python
// DocumentNotFoundError and TypeScript DocumentNotFound.
var ErrDocumentNotFound error = &helpers.RefusalError{
	Reason: "document_not_found", Err: errors.New("resolvers: document not found"),
}

// ErrRedirectRefused is returned, wrapped with ErrDirectoryUnavailable, when a key
// directory, a revocation list or a /.well-known/fora.json answers with a redirect:
// any 3xx status. A directory answers 200 itself, because its address is the origin
// its signer committed to and a redirect would hand key lookup to another one, and
// profile 1.1 reads a revocation list and a manifest the same way. A verdict on what
// the party serves, like ErrMediaTypeRefused; the error names the read and its status,
// never the Location. A license document read follows redirects, and a hop it will not
// follow is ErrDirectoryUnavailable alone, as is a Location the HTTP client cannot
// parse. Its message, which names the key directory, is the one the Python
// RedirectRefusedError and TypeScript RedirectRefused peers carry.
var ErrRedirectRefused error = &helpers.RefusalError{
	Reason: "redirect_refused",
	Err:    errors.New("resolvers: a key directory is never fetched through a redirect"),
}

// maxDocumentFetch bounds one document read whatever client was injected: a
// ReadOptions.Client may carry no timeout at all. The manifest resolvers' ceiling.
const maxDocumentFetch = maxManifestFetch

// Document is one document a reader fetched and accepted.
type Document[M proto.Message] struct {
	// Message is the parsed generated message.
	Message M
	// MediaType is the Content-Type essence the document was served under,
	// lowercased and without parameters. For the manifest and the WBA directory it
	// is the media type the protocol names, since anything else is refused; for a
	// revocation list, which the protocol names none for, it is whatever was
	// served, or "".
	MediaType string
	// URL is the URL that was fetched.
	URL string
	// Body is the bytes as served.
	Body []byte
}

// LicenseDocument is the document a License.uri names, verified against
// License.uri_digest.
type LicenseDocument struct {
	// Body is the bytes as served.
	Body []byte
	// Digest is the digest of Body in "method:hexdigest" form. Equal to the
	// license's uri_digest, since anything else is refused.
	Digest string
	// MediaType is the Content-Type essence the document was served under, or "".
	// The protocol names no media type for a license document, so it is not checked.
	MediaType string
	// URL is the URL that was fetched.
	URL string
}

// ReadManifest fetches and checks domain's /.well-known/fora.json.
//
// The media type must be application/json, the body JSON, ver a recognised major
// version, and the document must pass helpers.CheckStrict as a WellKnownManifest. The
// body is read only when served as this document, and other members only under a
// recognised ver, which decides what they mean.
//
// A domain that is not a bare host (a port is allowed) wraps
// helpers.ErrInvalidHost and is refused before anything is dialled. The manifest is
// fetched with no redirect. Otherwise a failure wraps ErrDirectoryUnavailable (the
// fetch failed, or the body is not JSON; a 404 also wraps ErrDocumentNotFound, and
// any 3xx ErrRedirectRefused), ErrMediaTypeRefused,
// ErrManifestVersionRefused, or helpers.ErrStrictViolation.
func ReadManifest(ctx context.Context, domain string, opts ReadOptions) (*Document[*forav1.WellKnownManifest], error) {
	if bare, err := helpers.IsBareHost(domain); err != nil || !bare {
		return nil, fmt.Errorf("resolvers: read manifest: %w: %q is not a bare host", helpers.ErrInvalidHost, domain)
	}
	f, err := fetchDocumentNoRedirect(ctx, opts.client(), "https://"+domain+helpers.WellKnownPath)
	if err != nil {
		return nil, err
	}
	return acceptDocument(manifestKind, f, &forav1.WellKnownManifest{})
}

// ReadWBADirectory fetches and checks a WBA key directory. urlOrDomain is the
// directory's full URL, or a bare host whose directory is read from
// https://host/.well-known/http-message-signatures-directory.
//
// The directory is fetched with no redirect: a redirect fails the fetch. The media
// type must be application/http-message-signatures-directory+json, the body must
// pass helpers.CheckStrict as a WBAFile, and the response must carry a valid
// response signature by every key it lists, judged at opts.Now (the wall clock
// when it is zero). Key validity windows and revocation are not evaluated: that is
// WBAKeyResolver's job, and a directory listing an expired key is still a
// well-formed directory. A failure wraps helpers.ErrInvalidHost,
// ErrDirectoryUnavailable (with ErrDocumentNotFound for a 404 and
// ErrRedirectRefused for any 3xx), ErrMediaTypeRefused, helpers.ErrStrictViolation,
// or helpers.ErrDirectoryResponseUnsigned (with helpers.ErrDigestMismatch when the
// Content-Digest does not match the body).
//
// It checks what a party publishes, so every listed key must have signed. A
// verifier reads a directory through WBAKeyResolver or CachedOfferKeyResolver
// instead, which use only the keys whose response signature verifies, as
// WBAFile.keys requires.
func ReadWBADirectory(ctx context.Context, urlOrDomain string, opts ReadOptions) (*Document[*forav1.WBAFile], error) {
	url := urlOrDomain
	if !strings.Contains(urlOrDomain, "://") {
		if bare, err := helpers.IsBareHost(urlOrDomain); err != nil || !bare {
			return nil, fmt.Errorf("resolvers: read WBA directory: %w: %q is neither a URL nor a bare host",
				helpers.ErrInvalidHost, urlOrDomain)
		}
		url = "https://" + urlOrDomain + WBADirectoryPath
	}
	f, err := fetchDocumentNoRedirect(ctx, opts.client(), url)
	if err != nil {
		return nil, err
	}
	doc, err := acceptDocument(wbaDirectoryKind, f, &forav1.WBAFile{})
	if err != nil {
		return nil, err
	}
	signed, err := signedDirectoryKeys(f, doc.Message, opts.now())
	if err != nil {
		return nil, fmt.Errorf("resolvers: %w", err)
	}
	if len(signed.GetKeys()) != len(doc.Message.GetKeys()) {
		return nil, fmt.Errorf("resolvers: %w: %d of %d listed keys signed the response at %s",
			helpers.ErrDirectoryResponseUnsigned, len(signed.GetKeys()), len(doc.Message.GetKeys()), f.url)
	}
	return doc, nil
}

// ReadRevocationList fetches and checks the key revocation list at url, a
// directory's revocation_url. The protocol names no media type for this document,
// so the label is reported and not checked. The list is fetched with no redirect.
// The body must pass helpers.CheckStrict as a KeyRevocationList. Whether url sits on
// the directory's origin is the caller's question: WBAKeyResolver refuses a directory
// whose list does not. A failure wraps ErrDirectoryUnavailable (a 404 also wraps
// ErrDocumentNotFound, and any 3xx ErrRedirectRefused) or helpers.ErrStrictViolation.
func ReadRevocationList(
	ctx context.Context,
	url string,
	opts ReadOptions,
) (*Document[*forav1.KeyRevocationList], error) {
	f, err := fetchDocumentNoRedirect(ctx, opts.client(), url)
	if err != nil {
		return nil, err
	}
	return acceptDocument(revocationListKind, f, &forav1.KeyRevocationList{})
}

// ReadLicenseDocument fetches the document license.uri names and verifies it
// against license.uri_digest.
//
// The license itself is checked first, with helpers.CheckStrictMessage, so a uri
// without a digest, or a digest whose method is not sha256, sha384 or sha512, is
// refused before anything is dialled. The fetched bytes are then hashed with the
// digest's method and compared with it. The protocol names no media type for a
// license document, so the label is reported and not checked. A uri with a scheme
// other than https, such as a data-labels identifier that is not a URL, is refused
// by the scheme guard and wraps ErrDirectoryUnavailable: it names a document, not
// a place to fetch one.
//
// A license with no uri is an error that wraps none of the sentinels. Otherwise a
// failure wraps helpers.ErrStrictViolation, ErrDirectoryUnavailable (a 404 also
// wraps ErrDocumentNotFound) or ErrDigestMismatch.
func ReadLicenseDocument(ctx context.Context, license *forav1.License, opts ReadOptions) (*LicenseDocument, error) {
	if license.GetUri() == "" {
		return nil, errors.New("resolvers: read license document: the license carries no uri")
	}
	if err := helpers.CheckStrictMessage(license); err != nil {
		return nil, fmt.Errorf("resolvers: read license document: fora.v1.License %w", err)
	}
	f, err := fetchDocument(ctx, opts.client(), license.GetUri())
	if err != nil {
		return nil, err
	}
	return verifyLicenseDigest(license.GetUriDigest(), f)
}

// fetchRevocationList GETs url through client and decodes the KeyRevocationList
// leniently. Any failure wraps ErrDirectoryUnavailable; WBAKeyResolver's revocation
// refresh logs it and keeps the snapshot it holds.
func fetchRevocationList(ctx context.Context, client *http.Client, url string) (*forav1.KeyRevocationList, error) {
	f, err := fetchDocumentNoRedirect(ctx, client, url)
	if err != nil {
		return nil, err
	}
	var list forav1.KeyRevocationList
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(f.body, &list); err != nil {
		return nil, fmt.Errorf("%w: decode: %w", ErrDirectoryUnavailable, err)
	}
	return &list, nil
}

// docKind is what the contract says about one document: its message, and the
// media type it is served under when the protocol names one.
type docKind struct {
	message     string
	mediaType   string
	versionGate bool // ver is read before any other member (the manifest's rule)
}

var (
	manifestKind       = docKind{message: "fora.v1.WellKnownManifest", mediaType: ManifestMediaType, versionGate: true}
	wbaDirectoryKind   = docKind{message: "fora.v1.WBAFile", mediaType: WBADirectoryMediaType}
	revocationListKind = docKind{message: "fora.v1.KeyRevocationList"}
)

// acceptDocument checks a fetched document as kind and decodes it into msg: the media
// type the protocol names, if any; the body as JSON; the manifest's ver; the strict
// contract. The body is read only when served as this document, and the manifest's
// other members only under a recognised ver, which decides what they mean. Pure: the
// document-check corpus replays it with the bytes and the label it carries, so the
// three languages answer one document with one verdict.
func acceptDocument[M proto.Message](kind docKind, f fetchedDocument, msg M) (*Document[M], error) {
	if kind.mediaType != "" && f.mediaType != kind.mediaType {
		served := "no media type"
		if f.mediaType != "" {
			served = fmt.Sprintf("%q", f.mediaType)
		}
		return nil, fmt.Errorf("%w: %s was served with %s, not %q", ErrMediaTypeRefused, f.url, served, kind.mediaType)
	}
	if !utf8.Valid(f.body) || !json.Valid(f.body) {
		return nil, documentUnavailable(fmt.Errorf("%w: decode %s: not JSON", ErrDirectoryUnavailable, f.url))
	}
	if kind.versionGate {
		var probe struct {
			Ver json.RawMessage `json:"ver"`
		}
		_ = json.Unmarshal(f.body, &probe) // a body that is not an object carries no ver
		if err := helpers.CheckWellKnownManifestVersion(manifestVer(probe.Ver)); err != nil {
			return nil, fmt.Errorf("resolvers: %w", err)
		}
	}
	if err := helpers.CheckStrict(kind.message, f.body); err != nil {
		return nil, fmt.Errorf("resolvers: %w", err)
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(f.body, msg); err != nil {
		return nil, fmt.Errorf("resolvers: %w: %s: %s", helpers.ErrStrictViolation, kind.message, err.Error())
	}
	return &Document[M]{Message: msg, MediaType: f.mediaType, URL: f.url, Body: f.body}, nil
}

// verifyLicenseDigest hashes the fetched bytes with uriDigest's method and
// compares. Pure, and replayed by the license-digest corpus. uriDigest has passed
// the strict License check by the time a reader calls this, so its method is one
// of the three the contract admits; a value that is not is an error.
func verifyLicenseDigest(uriDigest string, f fetchedDocument) (*LicenseDocument, error) {
	method, expected, _ := strings.Cut(uriDigest, ":")
	var h hash.Hash
	switch method {
	case "sha256":
		h = sha256.New()
	case "sha384":
		h = sha512.New384()
	case "sha512":
		h = sha512.New()
	default:
		return nil, fmt.Errorf("resolvers: uri_digest names no supported method: %q", method)
	}
	h.Write(f.body)
	actual := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return nil, fmt.Errorf("%w: document at %s hashes to %s:%s, the license pins %s",
			ErrDigestMismatch, f.url, method, actual, uriDigest)
	}
	return &LicenseDocument{Body: f.body, Digest: method + ":" + actual, MediaType: f.mediaType, URL: f.url}, nil
}
