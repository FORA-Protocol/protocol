package resolvers_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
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

const licenseText = "Licensed for retrieval-augmented answers, attribution required.\n"

type served struct {
	body        string
	contentType string // "" sends no Content-Type
	status      int
	// signed answers as a key directory: signed by every listed key a test
	// registered, under the profile's media type (writeSignedDirectory).
	signed bool
}

// documentOrigin starts a peer that serves each path's document verbatim, and 404 for
// every other path.
func documentOrigin(t *testing.T, docs map[string]served) *harness.Peer {
	t.Helper()
	peer := harness.NewPeer(t)
	for path, doc := range docs {
		if doc.signed {
			peer.Handle(path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeSignedDirectory(w, r, []byte(doc.body))
			}))
			continue
		}
		answer := harness.Bytes([]byte(doc.body))
		if doc.contentType != "" {
			answer = answer.WithHeader("Content-Type", doc.contentType)
		} else {
			answer = answer.WithoutContentType()
		}
		if doc.status != 0 {
			answer = answer.WithStatus(doc.status)
		}
		peer.Route(path, answer)
	}
	return peer
}

// reading is the options a reader takes to reach the peer: its trust parameter set to the
// run's test CA, and nothing else.
func reading(p *harness.Peer) resolvers.ReadOptions { return resolvers.ReadOptions{RootCAs: p.Trust} }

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

func TestReadManifestRefusesAValueThatIsNotABareHost(t *testing.T) {
	_, err := resolvers.ReadManifest(context.Background(), "exchange.example/elsewhere", resolvers.ReadOptions{})
	if !errors.Is(err, helpers.ErrInvalidHost) {
		t.Fatalf("err = %v, want ErrInvalidHost", err)
	}
}

func TestReadManifestDialsThroughTheGuards(t *testing.T) {
	doc := served{body: `{"ver":"1.0","role":"ROLE_EXCHANGE"}`, contentType: "application/json"}
	t.Run("address guard", func(t *testing.T) {
		blocked := harness.NewBlocked(t)
		_, err := resolvers.ReadManifest(context.Background(), blocked.Host, resolvers.ReadOptions{RootCAs: blocked.Trust})
		if !errors.Is(err, resolvers.ErrDirectoryUnavailable) {
			t.Fatalf("loopback read through the guarded client: %v", err)
		}
		// The control: the same read of a manifest at an address the guard passes
		// succeeds, so the refusal above is the address and not the read.
		peer := documentOrigin(t, map[string]served{helpers.WellKnownPath: doc})
		if _, err := resolvers.ReadManifest(context.Background(), peer.Host, reading(peer)); err != nil {
			t.Fatalf("the control read of the peer: %v", err)
		}
	})
	t.Run("scheme guard", func(t *testing.T) {
		peer := documentOrigin(t, map[string]served{helpers.WellKnownPath: doc})
		opts := reading(peer)
		opts.Scheme = "http"
		if _, err := resolvers.ReadManifest(context.Background(), peer.Host, opts); !errors.Is(
			err,
			resolvers.ErrDirectoryUnavailable,
		) {
			t.Fatalf("plaintext read by default: %v", err)
		}
		if n := peer.Connections(); n != 0 {
			t.Fatalf("the plaintext read opened %d connections to the peer; the scheme guard must refuse first", n)
		}
		// The control: the same read over https reaches the peer.
		if _, err := resolvers.ReadManifest(context.Background(), peer.Host, reading(peer)); err != nil {
			t.Fatalf("the control read of the peer: %v", err)
		}
	})
}

const readerJWK = `{"kty":"OKP","crv":"Ed25519","use":"sig","alg":"EdDSA",` +
	`"x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","not_before":"2026-05-01T00:00:00Z",` +
	`"not_after":"2027-05-01T00:00:00Z"}`

func init() {
	// The private half of readerJWK, the RFC 8037 Appendix A test key.
	priv, _ := harness.KeyFromSeedBytes(harness.SeedBytes(vectorio.RFC8037SeedHex)).Pair()
	registerDirectoryKey(priv)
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
		t.Run(tc.name, func(t *testing.T) {
			srv := harness.NewPeer(t)
			answer := harness.Bytes(nil).WithStatus(tc.status)
			if tc.location != "" {
				answer = answer.WithHeader("Location", tc.location)
			}
			srv.Route(resolvers.WBADirectoryPath, answer)
			srv.Handle("/elsewhere", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeSignedDirectory(w, r, []byte(`{"keys":[`+readerJWK+`]}`))
			}))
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
		})
	}
}

// TestReadWBADirectoryALocationTheClientCannotParse: Go's HTTP client rejects an
// answer whose Location it cannot parse before the read sees the status, so the
// read reports an unavailable directory and not a refused redirect. Nothing is
// fetched from that Location either way. The TypeScript read sees the status first
// and reports a refused redirect.
func TestReadWBADirectoryALocationTheClientCannotParse(t *testing.T) {
	srv := servedBy(t, harness.Bytes(nil).WithStatus(http.StatusFound).WithHeader("Location", "http://[::1"))
	_, err := resolvers.ReadWBADirectory(context.Background(), srv.Host, reading(srv))
	if !errors.Is(err, resolvers.ErrDirectoryUnavailable) || errors.Is(err, resolvers.ErrRedirectRefused) {
		t.Fatalf("err = %v, want ErrDirectoryUnavailable and not ErrRedirectRefused", err)
	}
}

// TestReadWBADirectoryReportsADigestMismatchAsUnsigned: a response whose
// Content-Digest does not match its body carries no signature any listed key can
// be checked against, so the reader refuses it as unsigned, as the Python and
// TypeScript readers do, and the digest mismatch stays in the chain.
func TestReadWBADirectoryReportsADigestMismatchAsUnsigned(t *testing.T) {
	body := []byte(`{"keys":[` + readerJWK + `]}`)
	srv := harness.NewPeer(t)
	srv.Handle("/signed", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeSignedDirectory(w, r, body)
	}))
	srv.Handle("/wrong-digest", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeDirectoryWithWrongDigest(w, r, body)
	}))
	plain := reading(srv)
	if _, err := resolvers.ReadWBADirectory(context.Background(), srv.URL+"/signed", plain); err != nil {
		t.Fatalf("the directory with its own digest: %v", err)
	}
	_, err := resolvers.ReadWBADirectory(context.Background(), srv.URL+"/wrong-digest", plain)
	if !errors.Is(err, helpers.ErrDirectoryResponseUnsigned) || !errors.Is(err, helpers.ErrDigestMismatch) {
		t.Fatalf("err = %v, want ErrDirectoryResponseUnsigned with ErrDigestMismatch", err)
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

// TestReadRevocationListFollowsARedirect: a revocation list may follow a redirect,
// so a followed one that ends at a 404 is a missing document, never a refused
// redirect, and a 3xx the read does not follow is unavailable and nothing more.
func TestReadRevocationListFollowsARedirect(t *testing.T) {
	srv := harness.NewPeer(t)
	srv.Route("/list", harness.Bytes([]byte(`{"as_of":"2026-05-01T12:00:00Z","revoked":[]}`)).
		WithHeader("Content-Type", "application/json"))
	srv.Route("/moved", harness.Redirect("/list"))
	srv.Route("/moved-away", harness.Redirect("/gone"))
	srv.Route("/no-location", harness.Bytes(nil).WithStatus(http.StatusFound))
	srv.Route("/choices", harness.Bytes(nil).WithStatus(http.StatusMultipleChoices).WithHeader("Location", "/list"))
	srv.Route("/not-modified", harness.Bytes(nil).WithStatus(http.StatusNotModified))
	plain := reading(srv)
	ctx := context.Background()
	if _, err := resolvers.ReadRevocationList(ctx, srv.URL+"/moved", plain); err != nil {
		t.Fatalf("a redirect to the list: %v", err)
	}
	_, err := resolvers.ReadRevocationList(ctx, srv.URL+"/moved-away", plain)
	if !errors.Is(err, resolvers.ErrDocumentNotFound) || errors.Is(err, resolvers.ErrRedirectRefused) {
		t.Errorf("a redirect to a 404: err = %v, want ErrDocumentNotFound and not ErrRedirectRefused", err)
	}
	for _, path := range []string{"/no-location", "/choices", "/not-modified"} {
		_, err := resolvers.ReadRevocationList(ctx, srv.URL+path, plain)
		if !errors.Is(err, resolvers.ErrDirectoryUnavailable) ||
			errors.Is(err, resolvers.ErrRedirectRefused) || errors.Is(err, resolvers.ErrDocumentNotFound) {
			t.Errorf("%s: err = %v, want ErrDirectoryUnavailable alone", path, err)
		}
	}
}

func TestReadWBADirectoryRefusals(t *testing.T) {
	cases := []struct {
		name string
		doc  served
		want error
	}{
		{
			"plain json",
			served{body: `{"keys":[` + readerJWK + `]}`, contentType: "application/json"},
			resolvers.ErrMediaTypeRefused,
		},
		// The JWK Set type the v1.0.8 reference directories served is not the
		// profile's: there is no transition window for it.
		{
			"the JWK Set media type",
			served{body: `{"keys":[` + readerJWK + `]}`, contentType: "application/jwk-set+json"},
			resolvers.ErrMediaTypeRefused,
		},
		// A directory whose response no listed key signed.
		{
			"unsigned response",
			served{body: `{"keys":[` + readerJWK + `]}`, contentType: resolvers.WBADirectoryMediaType},
			helpers.ErrDirectoryResponseUnsigned,
		},
		{
			"key carrying a kid",
			served{body: `{"keys":[{"kid":"k1","kty":"OKP"}]}`, contentType: resolvers.WBADirectoryMediaType},
			helpers.ErrStrictViolation,
		},
		{
			"lower camel member",
			served{
				body:        `{"revocationUrl":"https://agent.example/r.json"}`,
				contentType: resolvers.WBADirectoryMediaType,
			},
			helpers.ErrStrictViolation,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := documentOrigin(t, map[string]served{resolvers.WBADirectoryPath: tc.doc})
			if _, err := resolvers.ReadWBADirectory(
				context.Background(),
				srv.Host,
				reading(srv),
			); !errors.Is(
				err,
				tc.want,
			) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestReadRevocationList(t *testing.T) {
	srv := documentOrigin(t, map[string]served{
		"/ok":      {body: `{"as_of":"2026-05-01T12:00:00Z","revoked":["tp"]}`, contentType: "text/plain"},
		"/unknown": {body: `{"as_of":"2026-05-01T12:00:00Z","revoked":[],"next":"x"}`, contentType: "application/json"},
		"/as-of":   {body: `{"as_of":"yesterday","revoked":[]}`, contentType: "application/json"},
	})
	plain := reading(srv)
	doc, err := resolvers.ReadRevocationList(context.Background(), srv.URL+"/ok", plain)
	if err != nil {
		t.Fatalf("ReadRevocationList: %v", err)
	}
	if got := doc.Message.GetRevoked(); len(got) != 1 || got[0] != "tp" || doc.MediaType != "text/plain" {
		t.Errorf("list = %v, media type %q", doc.Message, doc.MediaType)
	}
	for _, path := range []string{"/unknown", "/as-of"} {
		if _, err := resolvers.ReadRevocationList(
			context.Background(),
			srv.URL+path,
			plain,
		); !errors.Is(
			err,
			helpers.ErrStrictViolation,
		) {
			t.Errorf("%s: err = %v, want ErrStrictViolation", path, err)
		}
	}
}

func TestReadLicenseDocument(t *testing.T) {
	sum := sha256.Sum256([]byte(licenseText))
	digest := "sha256:" + hex.EncodeToString(sum[:])
	srv := documentOrigin(t, map[string]served{
		"/terms":   {body: licenseText, contentType: "text/plain; charset=utf-8"},
		"/amended": {body: licenseText + "Amended after the offer was signed.\n", contentType: "text/plain"},
	})
	plain := reading(srv)
	uri, digestPtr := srv.URL+"/terms", digest
	doc, err := resolvers.ReadLicenseDocument(
		context.Background(),
		&forav1.License{Uri: &uri, UriDigest: &digestPtr},
		plain,
	)
	if err != nil {
		t.Fatalf("ReadLicenseDocument: %v", err)
	}
	if string(doc.Body) != licenseText || doc.Digest != digest || doc.MediaType != "text/plain" {
		t.Errorf("document = %q, %q, %q", doc.Body, doc.Digest, doc.MediaType)
	}

	amended := srv.URL + "/amended"
	if _, err := resolvers.ReadLicenseDocument(
		context.Background(),
		&forav1.License{Uri: &amended, UriDigest: &digestPtr},
		plain,
	); !errors.Is(
		err,
		resolvers.ErrDigestMismatch,
	) {
		t.Errorf("amended document: err = %v, want ErrDigestMismatch", err)
	}
	if _, err := resolvers.ReadLicenseDocument(
		context.Background(),
		&forav1.License{Uri: &uri},
		plain,
	); !errors.Is(
		err,
		helpers.ErrStrictViolation,
	) {
		t.Errorf("uri without digest: err = %v, want ErrStrictViolation", err)
	}
	tdl := "tdl:ai-terms/2026"
	if _, err := resolvers.ReadLicenseDocument(
		context.Background(),
		&forav1.License{Uri: &tdl, UriDigest: &digestPtr},
		plain,
	); !errors.Is(
		err,
		resolvers.ErrDirectoryUnavailable,
	) {
		t.Errorf("non-URL uri: err = %v, want ErrDirectoryUnavailable", err)
	}
	id := "CC-BY-4.0"
	if _, err := resolvers.ReadLicenseDocument(context.Background(), &forav1.License{Id: &id}, plain); err == nil {
		t.Error("a license with no uri was read")
	}
}

// TestReadWBADirectoryJudgesResponseSignaturesAtReadOptionsNow: the reader judges a
// directory's response signatures at ReadOptions.Now, and at the wall clock when it
// is zero.
func TestReadWBADirectoryJudgesResponseSignaturesAtReadOptionsNow(t *testing.T) {
	created := int64(1_000_000_000)
	body := []byte(`{"keys":[` + readerJWK + `]}`)
	srv := harness.NewPeer(t)
	srv.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeSignedDirectoryWindow(w, r, body, created, created+60)
	}))
	plain := reading(srv)
	at := plain
	at.Now = time.Unix(created+30, 0)
	if _, err := resolvers.ReadWBADirectory(context.Background(), srv.Host, at); err != nil {
		t.Fatalf("inside the window: %v", err)
	}
	if _, err := resolvers.ReadWBADirectory(
		context.Background(),
		srv.Host,
		plain,
	); !errors.Is(
		err,
		helpers.ErrDirectoryResponseUnsigned,
	) {
		t.Fatalf("at the wall clock: err = %v, want ErrDirectoryResponseUnsigned", err)
	}
}
