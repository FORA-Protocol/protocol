package resolvers_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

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
