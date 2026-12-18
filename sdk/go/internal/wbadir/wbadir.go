// Package wbadir holds the well-known path of a Web Bot Auth key directory, the
// reader of a Signature-Agent value, and the reason tokens and errors of the
// Signature-Agent refusals.
//
// draft-ietf-webbotauth-httpsig-protocol-01 makes every Signature-Agent member the
// URL of the key set itself, so a FORA signer sends
// https://<host>/.well-known/http-message-signatures-directory and a FORA verifier
// reads that URL. The helpers, which write and read the member, and the key
// resolvers, which fetch the directory, need the same path. One copy keeps them
// from drifting.
//
// Internal on purpose: every SDK already exports the path under its own name
// (resolvers.WBADirectoryPath here), and the helpers tier may not import resolvers.
// The reader is here because the helpers signers and the connect purchase check
// share it, and it is internal because no SDK exports its reader: the Python and
// TypeScript readers are private too, so it has no counterpart in their public APIs.
// Its five errors, the reader's two and the three a signer or a verifier refuses a
// value's form or absence with, carry their tokens in the refusal type of
// internal/refusal, which helpers names RefusalError; helpers exports them under its
// own names and re-exports CheckHTTPSOrigin.
package wbadir

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/hostredact"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/refusal"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/urlref"
)

// The reason tokens of the Signature-Agent refusals, from the shared vocabulary
// (sdk/parity/reasons.json). Each of the five errors below carries one, so a refusal
// reports its token on every face that reads the value: the signers, the request
// verifier and the Broker purchase check.
const (
	// ReasonRequired: a signer was given no Signature-Agent value.
	ReasonRequired = "signature_agent_required"
	// ReasonForm: the Signature-Agent is not in a form the profile accepts.
	ReasonForm = "signature_agent_form"
	// ReasonIgnored: the member a signature covers carries parameters, so it is
	// ignored and names no key directory.
	ReasonIgnored = "signature_agent_ignored"
	// ReasonNotOrigin: the value's scheme and authority are not an https origin.
	ReasonNotOrigin = "signature_agent_not_origin"
	// ReasonNotKeyDirectory: the value is an https origin followed by something
	// other than the well-known key directory path.
	ReasonNotKeyDirectory = "signature_agent_not_key_directory"
)

// MemberRule reports whether err is a refusal of the Signature-Agent member a
// signature covers: a form the profile does not accept, a member that carries
// parameters, a value that is not an https origin, or one that names another URL.
// It is the one statement of which refusals those are. It matches the error with
// errors.Is, so it holds wherever the chain carries it, under another refusal too: a
// delivery proof refused for its member carries the member's error as its cause.
// ErrRequired is not a member rule: a signer refuses to sign without a value, so no
// request carries that refusal.
func MemberRule(err error) bool {
	return errors.Is(err, ErrForm) || errors.Is(err, ErrIgnored) ||
		errors.Is(err, ErrNotOrigin) || errors.Is(err, ErrNotKeyDirectory)
}

// The five Signature-Agent refusals, each a refusal error that carries its rule's
// token, so a refusal that wraps one reports the token through helpers.RefusalReason
// and errors.Is matches it. helpers exports each under its own name and documents it
// there.
var (
	// ErrRequired is helpers.ErrSignatureAgentRequired: a signing call given no value.
	ErrRequired error = &refusal.Error{
		Reason: ReasonRequired,
		Err:    errors.New("helpers: a signature needs the signer's Signature-Agent key directory"),
	}
	// ErrForm is helpers.ErrSignatureAgentForm: a Signature-Agent in a form the
	// profile does not accept.
	ErrForm error = &refusal.Error{
		Reason: ReasonForm,
		Err:    errors.New("helpers: Signature-Agent is not in a form the Web Bot Auth profile accepts"),
	}
	// ErrIgnored is helpers.ErrSignatureAgentIgnored: a covered member that carries
	// parameters. It wraps ErrForm.
	ErrIgnored error = &refusal.Error{
		Reason: ReasonIgnored,
		Err:    fmt.Errorf("%w: the covered member carries parameters, so it is ignored", ErrForm),
	}
	// ErrNotOrigin is helpers.ErrSignatureAgentNotOrigin: a value that is not an https
	// origin.
	ErrNotOrigin error = &refusal.Error{
		Reason: ReasonNotOrigin,
		Err:    errors.New("helpers: Signature-Agent is not an https origin"),
	}
	// ErrNotKeyDirectory is helpers.ErrSignatureAgentNotKeyDirectory: an https origin
	// followed by anything other than the well-known key directory path.
	ErrNotKeyDirectory error = &refusal.Error{
		Reason: ReasonNotKeyDirectory,
		Err:    errors.New("helpers: Signature-Agent is not the well-known key directory URL of an https origin"),
	}
)

// Path is the well-known path a key directory is served at (RFC 8615, registered
// by the Web Bot Auth draft).
const Path = "/.well-known/http-message-signatures-directory"

// URL is the key directory URL served from origin, a scheme and authority with no
// trailing slash: the URL a signer names, a verifier reports as KeyDirectory, and a
// resolver fetches.
func URL(origin string) string { return origin + Path }

// CheckHTTPSOrigin reports whether s is the ASCII serialization of an https
// origin, the origin a Signature-Agent key directory is served from:
// "https://" followed by a lowercase host (an IP literal allowed, an IPv6 one in
// brackets) and, only when it is not 443, ":port". Anything else wraps
// ErrNotOrigin: another scheme, uppercase, a path (even "/"), a query, a fragment,
// credentials, a host that ends in a dot, or a non-ASCII host, which an origin
// carries punycoded.
func CheckHTTPSOrigin(s string) error {
	rest, ok := strings.CutPrefix(s, "https://")
	if !ok {
		return notOrigin(s, "does not start with https://")
	}
	if rest == "" || strings.ContainsAny(rest, "/?#@\\%") {
		return notOrigin(s, "carries more than a host and port")
	}
	if !isLowerPrintableASCII(rest) {
		return notOrigin(s, "is not a lowercase ASCII origin")
	}
	u, err := url.Parse(s)
	if err != nil || u.Host != rest || !isOriginHost(u.Hostname()) {
		return notOrigin(s, "is not a host[:port]")
	}
	return checkOriginPort(s, rest, u.Port())
}

// notOrigin is the ErrNotOrigin refusal of s, which names s with any userinfo
// redacted: a Signature-Agent can carry a credential, and the message reaches logs.
func notOrigin(s, why string) error {
	return fmt.Errorf("%w: %q %s", ErrNotOrigin, hostredact.Userinfo(s), why)
}

// isLowerPrintableASCII reports whether s holds only printable ASCII with no
// uppercase letter.
func isLowerPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 0x80 || c < 0x21 || (c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// isOriginHost reports whether host, as url.Hostname returns it, is an IP literal
// or a registered name isOriginHostName accepts.
func isOriginHost(host string) bool {
	if strings.Contains(host, ":") {
		return net.ParseIP(host) != nil
	}
	return isOriginHostName(host)
}

// checkOriginPort refuses a port that is empty after a colon, zero, written with a
// leading zero, out of range, or the https default 443.
func checkOriginPort(s, rest, port string) error {
	if port == "" && !strings.HasSuffix(rest, ":") {
		return nil
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || port[0] == '0' {
		return notOrigin(s, "carries an invalid port")
	}
	if port == urlref.HTTPSPort {
		return notOrigin(s, "spells out the default port")
	}
	return nil
}

// isOriginHostName reports whether name is a lowercase registered name or IPv4
// literal: letters, digits, '-', '.' and '_' only, with no empty label. A name
// that ends in a dot, the root label of a fully qualified name, is refused:
// "agent.example." and "agent.example" name one host, and WG-01 §5.5 compares
// identifiers after the RFC 3986 normalization, which keeps the dot, so accepting
// it would give one key directory a second identity.
func isOriginHostName(name string) bool {
	if name == "" || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_':
		default:
			return false
		}
	}
	return true
}

// ReadKeyDirectory reads a Signature-Agent value as the key directory it names
// and returns that directory's https origin. It is the one reader of a
// Signature-Agent value: the helpers signers and the connect Broker purchase check
// both call it, so they agree on what a valid value is. Two values name one:
//
//   - the well-known URL https://<origin>/.well-known/http-message-signatures-directory,
//     the form WG-01 signers send;
//   - the bare origin https://<origin>, which FORA completes to that URL. A -01
//     verifier would fetch the origin itself, so this is part of FORA's listed
//     Signature-Agent departure. It keeps every signer that sends the origin
//     working, and it does not widen whose key verifies: the identity is the host
//     in both readings.
//
// <origin> is what CheckHTTPSOrigin accepts, so a value that gets past it carries
// no userinfo; the refusals before it name the value with its userinfo redacted. A value with another scheme, or an
// authority that is not such an origin, wraps ErrNotOrigin. An https origin followed
// by another path, a query or a fragment wraps ErrNotKeyDirectory. The path is
// compared byte for byte, with no normalization.
func ReadKeyDirectory(value string) (string, error) {
	rest, ok := strings.CutPrefix(value, "https://")
	if !ok {
		return "", notOrigin(value, "does not start with https://")
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	origin := value[:len(value)-len(rest)+end]
	if err := CheckHTTPSOrigin(origin); err != nil {
		return "", err
	}
	switch tail := rest[end:]; {
	case tail == "" || tail == Path:
		return origin, nil
	case strings.Contains(tail, "#"):
		return "", fmt.Errorf("%w: %q carries a fragment", ErrNotKeyDirectory, value)
	case strings.Contains(tail, "?"):
		return "", fmt.Errorf("%w: %q carries a query", ErrNotKeyDirectory, value)
	default:
		return "", fmt.Errorf("%w: %q names a path other than %s", ErrNotKeyDirectory, value, Path)
	}
}
