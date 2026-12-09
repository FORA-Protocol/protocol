package resolvers

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/httpbody"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peerleg"
)

// fetchedDocument is one document as it was served.
type fetchedDocument struct {
	url       string
	body      []byte
	mediaType string // the Content-Type essence, lowercased; "" when absent
}

// fetchDocumentNoRedirect is the read of every document profile 1.1 reads with no
// redirect: a key directory, an entitlement key directory, a revocation list and a
// /.well-known/fora.json. A key directory answers 200 itself: its address is the
// origin its signer committed to, and a redirect would hand key lookup to another
// one. It reads over a copy of client that takes every
// redirect back as the answer, whatever policy the injected client carries, and
// refuses any 3xx as ErrRedirectRefused. The client's own redirect hook would see
// only a 301, 302, 303, 307 or 308 carrying a Location, and would carry that
// Location into the error. The copy refuses anything but https before the injected
// transport sees it.
func fetchDocumentNoRedirect(ctx context.Context, client *http.Client, url string) (fetchedDocument, error) {
	return fetchDocumentNoRedirectUpTo(ctx, client, url, maxWellKnownDocBytes)
}

// fetchDocumentNoRedirectUpTo is fetchDocumentNoRedirect with limit in place of
// maxWellKnownDocBytes: the largest body the read accepts.
func fetchDocumentNoRedirectUpTo(ctx context.Context, client *http.Client, url string, limit int64) (
	fetchedDocument, error,
) {
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	noRedirect.Transport = peerleg.RequireHTTPS(transportOf(client))
	return getDocument(ctx, &noRedirect, url, true, limit)
}

// transportOf is the round-tripper client sends through.
func transportOf(client *http.Client) http.RoundTripper {
	if client.Transport != nil {
		return client.Transport
	}
	return http.DefaultTransport
}

// vettedClient is a copy of client that holds the document reads' own rules whatever
// client the caller supplied: https for the first URL and every hop, at most five
// hops and none with credentials, then the caller's own CheckRedirect, which can only
// refuse more.
func vettedClient(client *http.Client) *http.Client {
	vetted := *client
	vetted.Transport = peerleg.RequireHTTPS(hopCheck{base: transportOf(client)})
	own := client.CheckRedirect
	vetted.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := checkRedirectHop(req, via); err != nil {
			return err
		}
		if own != nil {
			return own(req, via)
		}
		return nil
	}
	return &vetted
}

// fetchDocument GETs url through client and returns the body and its media type
// on 200. Every failure wraps ErrDirectoryUnavailable: a transport failure, a
// non-200 status, and a body past maxWellKnownDocBytes, which is refused rather
// than truncated. A truncated document that happens to decode is worse than a
// refusal, and a truncated license document would be reported as a digest
// mismatch it is not. A 404 also wraps ErrDocumentNotFound, and a URL that does not
// form a request the malformed_url refusal (helpers.RefusalReason).
//
// It is the GET of the two document reads that may follow redirects:
// ReadLicenseDocument, and WellKnownKeyResolver's read of its JWK Set
// (fetchWellKnownDoc). Every other document read is fetchDocumentNoRedirect, and both
// share getDocument.
func fetchDocument(ctx context.Context, client *http.Client, url string) (fetchedDocument, error) {
	return getDocument(ctx, vettedClient(client), url, false, maxWellKnownDocBytes)
}

// getDocument is fetchDocument, and fetchDocumentNoRedirect when refuseRedirect is
// set, reading at most limit bytes of body. The status is classified here, once, so
// the error names the read and its status and never a Location the server chose.
func getDocument(
	ctx context.Context, client *http.Client, url string, refuseRedirect bool, limit int64,
) (fetchedDocument, error) {
	ctx, cancel := context.WithTimeout(ctx, maxDocumentFetch)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fetchedDocument{}, fmt.Errorf("%w: request: %w", ErrDirectoryUnavailable, malformedURL(err))
	}
	resp, err := client.Do(req)
	if err != nil {
		return fetchedDocument{}, fmt.Errorf("%w: fetch: %w", ErrDirectoryUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if err := documentStatusError(resp.StatusCode, refuseRedirect); err != nil {
		return fetchedDocument{}, err
	}
	body, over, err := httpbody.ReadMax(resp.Body, limit)
	if err != nil {
		return fetchedDocument{}, fmt.Errorf("%w: read: %w", ErrDirectoryUnavailable, err)
	}
	if over {
		return fetchedDocument{}, fmt.Errorf(
			"%w: document exceeds the %d byte cap",
			ErrDirectoryUnavailable,
			limit,
		)
	}
	return fetchedDocument{url: url, body: body, mediaType: mediaTypeEssence(resp.Header.Get("Content-Type"))}, nil
}

// documentStatusError classifies the status of a document read: nil for a 200, else the
// error that names the read and its status.
func documentStatusError(status int, refuseRedirect bool) error {
	switch {
	case status == http.StatusOK:
		return nil
	case refuseRedirect && status >= 300 && status < 400:
		return fmt.Errorf("%w: %w: status %d", ErrRedirectRefused, ErrDirectoryUnavailable, status)
	case status == http.StatusNotFound:
		return fmt.Errorf("%w: %w: status %d", ErrDocumentNotFound, ErrDirectoryUnavailable, status)
	default:
		return documentUnavailable(fmt.Errorf("%w: status %d", ErrDirectoryUnavailable, status))
	}
}

// mediaTypeEssence is the type/subtype of a Content-Type value, lowercased, with
// its parameters dropped. "" when the header is absent.
func mediaTypeEssence(header string) string {
	essence, _, _ := strings.Cut(header, ";")
	return strings.ToLower(strings.TrimSpace(essence))
}
