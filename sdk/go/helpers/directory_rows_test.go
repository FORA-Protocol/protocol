package helpers

// The row of the directory-response corpus, and the row that Appendix E of the draft
// gives, which both emitters that write it read.

import (
	"net/http"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

type directoryResponseVector struct {
	Name string `json:"name"`
	// Section is set on a vector copied from the Web Bot Auth draft: the appendix
	// section it comes from.
	Section string `json:"section,omitempty"`
	// Authority is the host[:port] the directory was fetched from, the value of
	// "@authority";req.
	Authority      string `json:"authority"`
	Body           string `json:"body"`
	ContentDigest  string `json:"content_digest,omitempty"`
	SignatureInput string `json:"signature_input,omitempty"`
	Signature      string `json:"signature,omitempty"`
	// Keys are the Ed25519 keys the body lists, base64url without padding.
	Keys []string `json:"keys"`
	// SignerSeedsHex are the seeds of the keys that signed, in label order, so a
	// sign-face port can reproduce the headers.
	SignerSeedsHex []string `json:"signer_seeds_hex,omitempty"`
	Created        int64    `json:"created,omitempty"`
	Expires        int64    `json:"expires,omitempty"`
	Now            int64    `json:"now"`
	// ExpectedBase is set on a vector whose source states the signature base: the
	// base every SDK must rebuild byte for byte from the first signature.
	ExpectedBase string `json:"expected_base,omitempty"`
	// VerifiedKeys are the RFC 7638 thumbprints of the listed keys whose response signature
	// verifies, sorted; empty for a response that cannot be checked at all. Outcome is
	// "accepted", or "refused:digest_mismatch" or "refused:unsigned" for such a response.
	VerifiedKeys []string `json:"verified_keys"`
	Outcome      string   `json:"outcome"`
}

// header is the response headers the vector carries.
func (v directoryResponseVector) header() http.Header {
	h := http.Header{}
	if v.ContentDigest != "" {
		h.Set("Content-Digest", v.ContentDigest)
	}
	if v.SignatureInput != "" {
		h.Set("Signature-Input", v.SignatureInput)
		h.Set("Signature", v.Signature)
	}
	return h
}

// appendixEDirectoryName names the E.2.3 vector in directory-response-vectors.json.
const appendixEDirectoryName = "e2_3_signed_directory_response"

// appendixEDirectory is Appendix E.2.3, the signed directory response, copied
// from the draft, as a directory-response vector. Its signature carries no alg. The
// signer's seed is the RFC 9421 Appendix B.1.4 key's; the verified keys are left to
// the directory-response oracle.
func appendixEDirectory() directoryResponseVector {
	const (
		inner = `("@authority";req "content-digest");created=1735689600;expires=4889289600;` +
			`keyid="` + appendixEdKeyID + `";tag="http-message-signatures-directory"`
		digest  = "sha-256=:CADMT2aBdV/rqQr/NIru64ERQkCobVvllA4V0fLFDu0=:"
		created = int64(1735689600)
		expires = int64(4889289600)
	)
	return directoryResponseVector{
		Name: appendixEDirectoryName, Section: "E.2.3", Authority: "signature-agent.test",
		Body: `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"` + appendixEdKeyID +
			`","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs","use":"sig"}]}`,
		ContentDigest:  digest,
		SignatureInput: "binding=" + inner,
		Signature:      "binding=:l6P8R67tm3kujAxbHWio7ll01qrEZ0dKD/WWlGhNYEmTnFZM8Wt0VQ9zqGfvo7T/UMkBxsigzChM1Gpz7gOVBg==:",
		Keys:           []string{appendixEdPub()},
		SignerSeedsHex: []string{vectorio.RFC9421SeedHex},
		Created:        created, Expires: expires, Now: appendixENow,
		ExpectedBase: `"@authority";req: signature-agent.test` + "\n" +
			`"content-digest": ` + digest + "\n" +
			`"@signature-params": ` + inner,
	}
}
