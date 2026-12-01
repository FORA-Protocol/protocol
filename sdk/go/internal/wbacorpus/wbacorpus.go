// Package wbacorpus holds the signer list of the Web Bot Auth -01 Signature-Agent
// corpus, helpers/testdata/wba-signature-agent-vectors.json: the row the helpers
// emitter writes and the replays in other packages read, and the one reader of it.
//
// It takes no *testing.T, like vectorio, so that a non-test package importing it does
// not register the -test.* flags.
package wbacorpus

import (
	"encoding/json"
	"errors"
	"io/fs"
)

// File is the corpus file name, under helpers/testdata.
const File = "wba-signature-agent-vectors.json"

// SignerRow is one signer case: the value a signer is configured with, and the
// Signature-Agent it sends or the refusal it signs nothing with.
type SignerRow struct {
	Name       string `json:"name"`
	Configured string `json:"configured"`
	// SignatureAgent is the Signature-Agent header of the signed request.
	SignatureAgent       string `json:"signature_agent,omitempty"`
	ExpectedKeyDirectory string `json:"expected_key_directory,omitempty"`
	// Outcome is "accepted", or "refused:<token>" when the signer signs nothing.
	Outcome string `json:"outcome"`
}

// Signer reads the signer list of the corpus File in dir, the helpers testdata
// directory. A list with no row is an error: a replay over it would check nothing.
func Signer(dir fs.FS) ([]SignerRow, error) {
	raw, err := fs.ReadFile(dir, File)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Signer []SignerRow `json:"signer"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Signer) == 0 {
		return nil, errors.New("wbacorpus: the corpus has no signer rows")
	}
	return doc.Signer, nil
}
