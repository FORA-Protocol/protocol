package resolvers_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// The document readers, driven against a peer of the peer network. Each reader
// dials through the SDK's guarded client by default, which reaches the peer because
// its address is public; the test CA is trusted only through ReadOptions.RootCAs, so the
// path under test is the default one. The verdicts on the bytes
// themselves are pinned across the three languages by the document-check and
// license-digest corpora; this file proves the readers reach those checks over
// HTTP and that every failure leaves as its sentinel.

func TestReadManifestReturnsTheManifestAndItsMediaType(t *testing.T) {
	srv := documentOrigin(t, map[string]served{
		helpers.WellKnownPath: {
			body:        `{"ver":"1.0","role":"ROLE_EXCHANGE","endpoint":"` + vectorio.ExchangeURL + `/rpc"}`,
			contentType: "application/json; charset=utf-8",
		},
	})
	doc, err := resolvers.ReadManifest(context.Background(), srv.Host, reading(srv))
	if err != nil {
		t.Fatalf("ReadManifest: %v", err)
	}
	if doc.Message.GetRole() != forav1.Role_ROLE_EXCHANGE || doc.Message.GetEndpoint() != vectorio.ExchangeURL+"/rpc" {
		t.Errorf("manifest = %v", doc.Message)
	}
	if doc.MediaType != resolvers.ManifestMediaType || doc.URL != srv.URL+helpers.WellKnownPath {
		t.Errorf("media type %q, url %q", doc.MediaType, doc.URL)
	}
}

func TestReadManifestRefusals(t *testing.T) {
	cases := []struct {
		name string
		doc  served
		want error
	}{
		{
			"unknown member",
			served{body: `{"ver":"1.0","role":"ROLE_EXCHANGE","endpoints":[]}`, contentType: "application/json"},
			helpers.ErrStrictViolation,
		},
		{
			"cross-field rule",
			served{
				body: `{"ver":"1.0","role":"ROLE_EXCHANGE","terms_digest":"sha256:` + strings.Repeat(
					"0",
					64,
				) + `"}`,
				contentType: "application/json",
			},
			helpers.ErrStrictViolation,
		},
		{
			"wrong media type",
			served{body: `{"ver":"1.0","role":"ROLE_EXCHANGE"}`, contentType: "text/plain"},
			resolvers.ErrMediaTypeRefused,
		},
		{"no media type", served{body: `{"ver":"1.0","role":"ROLE_EXCHANGE"}`}, resolvers.ErrMediaTypeRefused},
		{
			"version read first",
			served{body: `{"ver":"2.0","role":"ROLE_EXCHANGE","endpoints":[]}`, contentType: "application/json"},
			resolvers.ErrManifestVersionRefused,
		},
		{
			"not published",
			served{status: http.StatusNotFound, contentType: "application/json"},
			resolvers.ErrDirectoryUnavailable,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := documentOrigin(t, map[string]served{helpers.WellKnownPath: tc.doc})
			doc, err := resolvers.ReadManifest(context.Background(), srv.Host, reading(srv))
			if !errors.Is(err, tc.want) || doc != nil {
				t.Fatalf("ReadManifest = %v, %v; want %v", doc, err, tc.want)
			}
		})
	}
}

// TestReadManifestRefusesAValueThatIsNotABareHost: the manifest reader and the endpoint
// resolver read fora.json, and the WBA directory reader a directory named by its host,
// only from a host helpers.ParseHost accepts, so a path, a trailing root dot or an
// underscore is refused as an invalid host before anything is dialled.
func TestReadManifestRefusesAValueThatIsNotABareHost(t *testing.T) {
	ctx := context.Background()
	for _, host := range []string{"exchange.example/elsewhere", "exchange.example.", "exchange_example"} {
		_, err := resolvers.ReadManifest(ctx, host, resolvers.ReadOptions{})
		if !errors.Is(err, helpers.ErrInvalidHost) {
			t.Errorf("ReadManifest(%q): err = %v, want ErrInvalidHost", host, err)
		}
		_, err = resolvers.ReadWBADirectory(ctx, host, resolvers.ReadOptions{})
		if !errors.Is(err, helpers.ErrInvalidHost) || helpers.RefusalReason(err) != "invalid_host" {
			t.Errorf("ReadWBADirectory(%q): err = %v, want ErrInvalidHost, refused as invalid_host", host, err)
		}
		_, err = resolvers.NewWellKnownEndpointResolver(resolvers.WellKnownOptions{}).ResolveEndpoint(ctx, host)
		if !errors.Is(err, helpers.ErrInvalidHost) {
			t.Errorf("ResolveEndpoint(%q): err = %v, want ErrInvalidHost", host, err)
		}
	}
}

// TestReadManifestDialsThroughTheGuards: with no client supplied, each read goes through
// the guarded client, and each refusal reports the guard's token.
func TestReadManifestDialsThroughTheGuards(t *testing.T) {
	doc := served{body: `{"ver":"1.0","role":"ROLE_EXCHANGE"}`, contentType: "application/json"}
	t.Run("address guard", func(t *testing.T) {
		blocked := harness.NewBlocked(t)
		_, err := resolvers.ReadManifest(context.Background(), blocked.Host, resolvers.ReadOptions{RootCAs: blocked.Trust})
		if !errors.Is(err, resolvers.ErrDirectoryUnavailable) || helpers.RefusalReason(err) != "address_refused" {
			t.Fatalf("loopback read through the guarded client: %v (%q)", err, helpers.RefusalReason(err))
		}
		// The control: the same read of a manifest at an address the guard passes
		// succeeds, so the refusal above is the address and not the read.
		peer := documentOrigin(t, map[string]served{helpers.WellKnownPath: doc})
		if _, err := resolvers.ReadManifest(context.Background(), peer.Host, reading(peer)); err != nil {
			t.Fatalf("the control read of the peer: %v", err)
		}
	})
	t.Run("scheme guard", func(t *testing.T) {
		peer := documentOrigin(t, map[string]served{
			helpers.WellKnownPath:      doc,
			resolvers.WBADirectoryPath: {body: `{"keys":[` + readerJWK + `]}`, signed: true},
		})
		url := "http://" + peer.Host + resolvers.WBADirectoryPath
		_, err := resolvers.ReadWBADirectory(context.Background(), url, reading(peer))
		if !errors.Is(err, resolvers.ErrDirectoryUnavailable) || helpers.RefusalReason(err) != "scheme_refused" {
			t.Fatalf("plaintext read through the guarded client: %v (%q)", err, helpers.RefusalReason(err))
		}
		if n := peer.Connections(); n != 0 {
			t.Fatalf("the plaintext read opened %d connections to the peer; the scheme guard must refuse first", n)
		}
		// The control: the same read over https reaches the peer.
		if _, err := resolvers.ReadWBADirectory(context.Background(), peer.Host, reading(peer)); err != nil {
			t.Fatalf("the control read of the peer: %v", err)
		}
	})
}

func TestReadWBADirectoryByDomainAndByURL(t *testing.T) {
	srv := documentOrigin(t, map[string]served{
		resolvers.WBADirectoryPath: {body: `{"keys":[` + readerJWK + `]}`, signed: true},
	})
	for _, ref := range []string{srv.Host, srv.URL + resolvers.WBADirectoryPath} {
		doc, err := resolvers.ReadWBADirectory(context.Background(), ref, reading(srv))
		if err != nil {
			t.Fatalf("ReadWBADirectory(%q): %v", ref, err)
		}
		if len(doc.Message.GetKeys()) != 1 || doc.MediaType != resolvers.WBADirectoryMediaType {
			t.Errorf("ReadWBADirectory(%q) = %v, %q", ref, doc.Message, doc.MediaType)
		}
	}
}

// TestReadWBADirectoryRefusesARedirect: a key directory answers 200 itself. Any
// 3xx fails the read as ErrRedirectRefused, wrapped with ErrDirectoryUnavailable,
// whether or not the HTTP client would have followed it, and even when it leads to
// a well-formed, signed directory; a revocation list or a manifest may still follow
// one. The error names the read and its status, never the Location.
func TestReadWBADirectoryRefusesARedirect(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		location string
	}{
		{"301", http.StatusMovedPermanently, "/elsewhere"},
		{"302", http.StatusFound, "/elsewhere"},
		{"303", http.StatusSeeOther, "/elsewhere"},
		{"307", http.StatusTemporaryRedirect, "/elsewhere"},
		{"308", http.StatusPermanentRedirect, "/elsewhere"},
		{"302 to another host, with credentials", http.StatusFound, "https://user:secret@elsewhere.example/d?token=t"},
		{"302 with no Location", http.StatusFound, ""},
		{"300", http.StatusMultipleChoices, "/elsewhere"},
		{"304", http.StatusNotModified, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { refusesRedirectedDirectory(t, tc.status, tc.location) })
	}
}

// refusesRedirectedDirectory answers the directory read with status and location, and
// holds the refusal to the redirect sentinel and to naming nothing of the Location. The
// control reads the signed directory the redirect could lead to.
func refusesRedirectedDirectory(t *testing.T, status int, location string) {
	t.Helper()
	srv := harness.NewPeer(t)
	answer := harness.Bytes(nil).WithStatus(status)
	if location != "" {
		answer = answer.WithHeader("Location", location)
	}
	srv.Route(resolvers.WBADirectoryPath, answer)
	srv.Route("/elsewhere",
		stack.DirectoryAnswer(t, srv.Host, []byte(`{"keys":[`+readerJWK+`]}`), stack.DirectorySigned, wbaAnchor))
	plain := reading(srv)
	if _, err := resolvers.ReadWBADirectory(context.Background(), srv.URL+"/elsewhere", plain); err != nil {
		t.Fatalf("the document the redirect names, fetched directly: %v", err)
	}
	_, err := resolvers.ReadWBADirectory(context.Background(), srv.Host, plain)
	if !errors.Is(err, resolvers.ErrRedirectRefused) || !errors.Is(err, resolvers.ErrDirectoryUnavailable) {
		t.Fatalf("err = %v, want ErrRedirectRefused wrapped with ErrDirectoryUnavailable", err)
	}
	if errors.Is(err, resolvers.ErrDocumentNotFound) || errors.Is(err, resolvers.ErrUnknownKey) {
		t.Errorf("err = %v also reads as not found or as an unknown key", err)
	}
	for _, part := range []string{"secret", "token", "elsewhere"} {
		if strings.Contains(err.Error(), part) {
			t.Errorf("err = %q carries the Location (%q)", err, part)
		}
	}
}

// TestReadWBADirectoryALocationTheClientCannotParse: a client the caller supplies
// decides an answer whose Location it cannot parse. A plain net/http client, as here,
// rejects it before the read sees the status, with an error that carries no token, so
// the read reports an unavailable directory and not a refused redirect. Nothing is
// fetched from that Location either way. The client the SDK builds refuses the same
// answer as malformed_url (TestPeerKeyDirectoryReadRefusesAnUnparseableLocation).
func TestReadWBADirectoryALocationTheClientCannotParse(t *testing.T) {
	srv := harness.AnsweringPeer(t, harness.Bytes(nil).WithStatus(http.StatusFound).WithHeader("Location", "http://[::1"))
	own := resolvers.ReadOptions{Client: harness.OwnClient(t, srv.Target)}
	_, err := resolvers.ReadWBADirectory(context.Background(), srv.Host, own)
	if !errors.Is(err, resolvers.ErrDirectoryUnavailable) || errors.Is(err, resolvers.ErrRedirectRefused) ||
		resolvers.RefusalBeforeDial(err) != "" {
		t.Fatalf("err = %v, want ErrDirectoryUnavailable with no token and not ErrRedirectRefused", err)
	}
	if paths := srv.Paths(); len(paths) != 1 || paths[0] != resolvers.WBADirectoryPath {
		t.Fatalf("the peer received %v, want only the directory request", paths)
	}
}

// TestReadWBADirectoryReadsAnyResponseSignature: the reader does not check a
// directory's response signature. A response with none, one whose window ended before
// the reader's clock, one signed for another authority, and one whose Content-Digest
// does not match its body are each read, with the key they list. The positive control
// is the signed response.
func TestReadWBADirectoryReadsAnyResponseSignature(t *testing.T) {
	body := []byte(`{"keys":[` + readerJWK + `]}`)
	srv := harness.NewPeer(t)
	paths := map[string]stack.DirectoryFault{
		"/signed": stack.DirectorySigned, "/unsigned": stack.DirectoryUnsigned, "/stale": stack.DirectoryStale,
		"/other-authority": stack.DirectoryOtherAuthority, "/wrong-digest": stack.DirectoryWrongDigest,
	}
	for path, fault := range paths {
		srv.Route(path, stack.DirectoryAnswer(t, srv.Host, body, fault, wbaAnchor))
	}
	for path := range paths {
		doc, err := resolvers.ReadWBADirectory(context.Background(), srv.URL+path, reading(srv))
		if err != nil || len(doc.Message.GetKeys()) != 1 {
			t.Fatalf("%s: doc %v, err %v; want the one key it lists", path, doc, err)
		}
	}
}

// TestDocumentReadsReportA404AsNotFound: a document the server does not have is an
// unavailable document, like any other failed read, and also ErrDocumentNotFound,
// so a caller can tell an absent document from an unreachable one without reading
// the message. Every document read reports it; a 503 is unavailable and nothing
// more.
func TestDocumentReadsReportA404AsNotFound(t *testing.T) {
	sum := sha256.Sum256([]byte(licenseText))
	digest := "sha256:" + hex.EncodeToString(sum[:])
	srv := documentOrigin(t, map[string]served{
		"/ok":   {body: `{"as_of":"2026-05-01T12:00:00Z","revoked":[]}`, contentType: "application/json"},
		"/down": {status: http.StatusServiceUnavailable, contentType: "application/json"},
	})
	ctx, plain := context.Background(), reading(srv)
	if _, err := resolvers.ReadRevocationList(ctx, srv.URL+"/ok", plain); err != nil {
		t.Fatalf("a document the origin has: %v", err)
	}
	host, missing := srv.Host, srv.URL+"/missing"
	for name, read := range map[string]func() error{
		"manifest":        func() error { _, err := resolvers.ReadManifest(ctx, host, plain); return err },
		"key directory":   func() error { _, err := resolvers.ReadWBADirectory(ctx, host, plain); return err },
		"revocation list": func() error { _, err := resolvers.ReadRevocationList(ctx, missing, plain); return err },
		"license document": func() error {
			_, err := resolvers.ReadLicenseDocument(ctx, &forav1.License{Uri: &missing, UriDigest: &digest}, plain)
			return err
		},
	} {
		err := read()
		if !errors.Is(err, resolvers.ErrDocumentNotFound) || !errors.Is(err, resolvers.ErrDirectoryUnavailable) {
			t.Errorf("%s: err = %v, want ErrDocumentNotFound wrapped with ErrDirectoryUnavailable", name, err)
		}
		if errors.Is(err, resolvers.ErrRedirectRefused) || errors.Is(err, resolvers.ErrUnknownKey) {
			t.Errorf("%s: err = %v also reads as a refused redirect or an unknown key", name, err)
		}
	}
	_, err := resolvers.ReadRevocationList(ctx, srv.URL+"/down", plain)
	if !errors.Is(err, resolvers.ErrDirectoryUnavailable) || errors.Is(err, resolvers.ErrDocumentNotFound) {
		t.Errorf("a 503: err = %v, want ErrDirectoryUnavailable alone", err)
	}
}

// TestReadRevocationListRefusesARedirect: profile 1.1 reads no revocation list through
// a redirect. Every 3xx is refused as redirect_refused, and the list a redirect points
// at is never requested.
func TestReadRevocationListRefusesARedirect(t *testing.T) {
	srv := harness.NewPeer(t)
	srv.Route("/list", harness.Bytes([]byte(`{"as_of":"2026-05-01T12:00:00Z","revoked":[]}`)).
		WithHeader("Content-Type", "application/json"))
	srv.Route("/moved", harness.Redirect("/list"))
	srv.Route("/no-location", harness.Bytes(nil).WithStatus(http.StatusFound))
	srv.Route("/choices", harness.Bytes(nil).WithStatus(http.StatusMultipleChoices).WithHeader("Location", "/list"))
	srv.Route("/not-modified", harness.Bytes(nil).WithStatus(http.StatusNotModified))
	plain := reading(srv)
	ctx := context.Background()
	if _, err := resolvers.ReadRevocationList(ctx, srv.URL+"/list", plain); err != nil {
		t.Fatalf("the list itself: %v", err)
	}
	for _, path := range []string{"/moved", "/no-location", "/choices", "/not-modified"} {
		_, err := resolvers.ReadRevocationList(ctx, srv.URL+path, plain)
		_ = stack.Refused(t, err, "redirect_refused")
		if !errors.Is(err, resolvers.ErrDirectoryUnavailable) {
			t.Errorf("%s: err = %v, want it to wrap ErrDirectoryUnavailable too", path, err)
		}
	}
	if got := strings.Count(strings.Join(srv.Paths(), " "), "/list"); got != 1 {
		t.Errorf("/list was requested %d times, want once: no redirect was followed", got)
	}
}
