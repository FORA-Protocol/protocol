package resolvers_test

// Golden-vector emitter for the document-fetch corpus.
//
// Every document read ends in one decision about the status it was answered with,
// made once per language in the shared GET: a 200 is read, a 404 is a missing
// document on every read, any 3xx is a refused redirect on a key-directory read, and
// anything else is an unavailable document. That decision is where three languages
// could disagree about the same answer: Go's client consults its redirect hook only
// for a followable status carrying a Location, while the other two SDKs see every
// 3xx. This corpus makes the three answer the same statuses with the same verdict.
//
// document-fetch-vectors.json: {name, read, status, location, outcome}. read is
// "key_directory" (a read that refuses every redirect), "document" (one that may follow
// them), or "manifest" and "revocation_list", the public readers of /.well-known/fora.json
// and of a revocation list, which profile 1.1 reads with no redirect; location "" means
// the answer carries none; outcome is accepted, the answer is read, or one of
//
//	refused:document_not_found    a 404, which is also unavailable
//	refused:redirect_refused      a 3xx answering a read that follows no redirect, which
//	                              is also unavailable
//	refused:document_unavailable  any other failure
//
// A key_directory or document row records a terminal answer only: a read that follows a
// redirect needs a second answer, and following is not this decision. A manifest or
// revocation_list row that answers with a redirect points it at the same document on the
// same origin (movedPath), so the redirect is its one fault: a read that followed it would
// read the document. A Location the HTTP client cannot parse is left out, because it never
// reaches this decision: the client each SDK builds refuses that answer as malformed_url
// before the read sees its status, and a client the caller supplies refuses it in its own
// way (net/http with an error that carries no token). Go pins the refusal of the client it
// builds on a key-directory read in TestPeerKeyDirectoryReadRefusesAnUnparseableLocation.
//
// The outcomes are emitted by RUNNING each read against a server that answers each
// case — Go is the oracle, never a hand-authored table. `go test` asserts the committed
// file matches a fresh emit; a mismatch leaves a .got file beside the corpus
// (vectorio.Check).

import (
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// elsewhereDirectory is a Location naming another origin's key directory.
const elsewhereDirectory = "https://elsewhere.example/.well-known/http-message-signatures-directory"

// documentFetchCases enumerate the answers whose verdict must not drift, without it.
func documentFetchCases() []documentFetchVector {
	dir := func(name string, status int, location string) documentFetchVector {
		return documentFetchVector{
			Name:     "key_directory_" + name,
			Read:     readKeyDirectory,
			Status:   status,
			Location: location,
		}
	}
	doc := func(name string, status int, location string) documentFetchVector {
		return documentFetchVector{Name: "document_" + name, Read: readDocument, Status: status, Location: location}
	}
	terminal := []documentFetchVector{
		// The controls: an answer each read takes.
		dir("ok", http.StatusOK, ""),
		doc("ok", http.StatusOK, ""),

		// A document that is not there, on either read.
		dir("not_found", http.StatusNotFound, ""),
		doc("not_found", http.StatusNotFound, ""),

		// Answers that are no document and no redirect. A 403 and a 410 are refusals
		// of a sort, and not the 404 a caller may read as "absent".
		dir("forbidden", http.StatusForbidden, ""),
		dir("gone", http.StatusGone, ""),
		dir("server_error", http.StatusInternalServerError, ""),
		dir("unavailable", http.StatusServiceUnavailable, ""),
		doc("forbidden", http.StatusForbidden, ""),
		doc("gone", http.StatusGone, ""),
		doc("unavailable", http.StatusServiceUnavailable, ""),

		// Every redirect a key directory might answer with, followable or not, to
		// another origin, relative, carrying credentials, or out of http(s).
		dir("moved_permanently", http.StatusMovedPermanently, elsewhereDirectory),
		dir("found", http.StatusFound, elsewhereDirectory),
		dir("see_other", http.StatusSeeOther, elsewhereDirectory),
		dir("temporary_redirect", http.StatusTemporaryRedirect, elsewhereDirectory),
		dir("permanent_redirect", http.StatusPermanentRedirect, elsewhereDirectory),
		dir("found_relative", http.StatusFound, "/elsewhere"),
		dir("found_with_credentials", http.StatusFound, "https://user:secret@elsewhere.example/d?token=t"),
		dir("found_not_http", http.StatusFound, "ftp://elsewhere.example/d"),
		dir("found_no_location", http.StatusFound, ""),
		dir("multiple_choices", http.StatusMultipleChoices, elsewhereDirectory),
		dir("not_modified", http.StatusNotModified, ""),

		// The 3xx answers a read that may follow redirects does not follow.
		doc("found_no_location", http.StatusFound, ""),
		doc("multiple_choices", http.StatusMultipleChoices, elsewhereDirectory),
		doc("not_modified", http.StatusNotModified, ""),
	}
	return slices.Concat(terminal, noRedirectReadCases())
}

// noRedirectReadCases are the rows of the reads profile 1.1 moved to no redirect: a
// control each, and every redirect a client would follow, to the same document on the
// same origin.
func noRedirectReadCases() []documentFetchVector {
	reads := []string{readManifest, readRevocationList}
	redirects := []struct {
		name   string
		status int
	}{
		{"moved_permanently", http.StatusMovedPermanently},
		{"found", http.StatusFound},
		{"see_other", http.StatusSeeOther},
		{"temporary_redirect", http.StatusTemporaryRedirect},
		{"permanent_redirect", http.StatusPermanentRedirect},
	}
	out := make([]documentFetchVector, 0, len(reads)*(1+len(redirects)))
	for _, read := range reads {
		out = append(out, documentFetchVector{Name: read + "_ok", Read: read, Status: http.StatusOK})
		for _, r := range redirects {
			out = append(out, documentFetchVector{
				Name: read + "_" + r.name, Read: read, Status: r.status, Location: movedPath,
			})
		}
	}
	return out
}

// TestPeerGenerateDocumentFetchVectors emits the document-fetch golden corpus.
func TestPeerGenerateDocumentFetchVectors(t *testing.T) {
	cases := documentFetchCases()
	vectors := make([]documentFetchVector, 0, len(cases))
	for _, c := range cases {
		outcome, ok := documentFetchOutcome(readDocumentAnswer(t, c))
		if !ok {
			t.Fatalf("%s: the read failed with an error the corpus has no verdict for", c.Name)
		}
		c.Outcome = outcome
		vectors = append(vectors, c)
	}
	vectorio.Require(t, filepath.Join("testdata", "document-fetch-vectors.json"), map[string]any{
		"note": "The verdict a document read reports for each status it can be answered with, " +
			"derived by driving the shared GET. A key_directory read refuses every 3xx; a " +
			"document read may follow redirects, so only the 3xx answers it does not follow " +
			"are recorded. Under profile 1.1 a manifest read and a revocation_list read refuse " +
			"every 3xx too, each redirect pointing at the same document on the same origin. " +
			"not_found and redirect_refused are also unavailable.",
		"vectors": vectors,
	})
}

// documentFetchOutcome names the outcome err carries, the most specific first. ok is
// false for a failure that is not resolvers.ErrDirectoryUnavailable, which the emitter
// refuses to record rather than invent a word for.
func documentFetchOutcome(err error) (outcome string, ok bool) {
	switch {
	case err == nil:
		return vectorio.Accepted, true
	case !errors.Is(err, resolvers.ErrDirectoryUnavailable):
		return "", false
	default:
		return vectorio.Outcome(helpers.RefusalReason(err)), true
	}
}
