package helpers

import (
	"net/http"
	"strings"
)

// OutermostSigner names the caller of a request, the rule profile 1.1 adds for a
// request with several RFC 9421 signatures: the caller is the party whose
// signature no other signature on the request covers. On a request with one
// signature, that signature is the caller. A request on which more than one
// signature is left uncovered names no caller, and neither does one whose
// Signature-Input cannot be read.
//
// header is the request's header and verified is what VerifyMultisigRequest or
// VerifyMultisigRequestResolved returned for that same request, so every
// signature has already verified and every coverage of an earlier signature is
// complete. A signature covers another through a covered
// "signature";key=<label> component. The returned VerifiedRequest's
// KeyDirectory is the caller's key directory URL, and SignerHost returns the
// host of its origin.
func OutermostSigner(header http.Header, verified []VerifiedRequest) (VerifiedRequest, bool) {
	all, _, err := parseAllSignatures(header)
	if err != nil || len(all) == 0 || len(all) != len(verified) {
		return VerifiedRequest{}, false
	}
	covered := map[string]bool{}
	for _, p := range all {
		for _, c := range p.Covered {
			if strings.EqualFold(c.Name, "signature") {
				covered[componentParam(c, "key")] = true
			}
		}
	}
	var outer []VerifiedRequest
	for _, v := range verified {
		if !covered[v.Label] {
			outer = append(outer, v)
		}
	}
	if len(outer) != 1 {
		return VerifiedRequest{}, false
	}
	return outer[0], true
}

// SignerHost returns the signer's identity host, the value
// the presentation checks take as the caller. Under Web Bot Auth -01 a
// covered Signature-Agent member names the key directory URL (KeyDirectory);
// SignatureAgent is that URL's https origin, whose host is the identity, and
// SignerHost parses it with HostFromOrigin. A VerifiedRequest that carries no
// such origin names no host.
func (v VerifiedRequest) SignerHost() (Host, error) {
	return HostFromOrigin(v.SignatureAgent)
}
