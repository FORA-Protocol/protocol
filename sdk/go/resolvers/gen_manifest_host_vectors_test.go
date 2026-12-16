package resolvers_test

// Golden-vector emitter for the manifest-host corpus: which host each face that reads
// /.well-known/fora.json, or the WBA key directory of a bare host, dials for the host value
// it is handed, or which refusal it answers with before dialling. sdk/python and sdk/ts
// replay it through the same faces (HOST_FACES in their harnesses).
//
// Every read of fora.json, and the directory reader given a bare host, takes the host as
// the wire carries one, the shape helpers.ParseHost reads (helpers.IsBareDomain, a port
// allowed), and reads from the origin of that host. A trailing root dot, an underscore and a bracketed IPv6 literal
// are hosts a URL can hold that the wire rule refuses, so each is refused as
// invalid_host before anything is dialled. Each refused row carries one of them as its
// one fault; the accepted rows are the controls, a host and a host with its own port.
//
// Each row's outcome and expected_host are what the Go face did: the emitter drives it
// through a recording client and records the host it dialled, or the token of its
// refusal. It fails when that differs from the intent table below.
//
// DETERMINISM: the inputs are fixed literals, so re-running reproduces byte-identical
// output. `go test` asserts the committed file matches a fresh emit; a mismatch leaves a
// .got file beside the corpus (vectorio.Check).

import (
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// manifestHostFaces are the faces that read /.well-known/fora.json for a host, and the WBA
// directory reader, which reads a bare host's key directory.
var manifestHostFaces = []string{faceManifestReader, faceEndpointResolver, faceRequirements, faceDirectoryReader}

// manifestHostCases are the host values each face is handed, and the outcome each is
// meant to have.
var manifestHostCases = []struct{ name, host, want string }{
	{"host", "exchange.example", vectorio.Accepted},
	{"host_with_port", "exchange.example:8443", vectorio.Accepted},
	{"trailing_root_dot", "exchange.example.", "refused:invalid_host"},
	{"underscore", "exchange_example", "refused:invalid_host"},
	{"bracketed_ipv6", "[2001:db8::1]", "refused:invalid_host"},
}

func buildManifestHostCorpus(t *testing.T) manifestHostCorpus {
	t.Helper()
	vectors := make([]manifestHostVector, 0, len(manifestHostFaces)*len(manifestHostCases))
	for _, face := range manifestHostFaces {
		for _, c := range manifestHostCases {
			name := face + "/" + c.name
			v := driveManifestHostRead(t, name, face, c.host)
			if v.Outcome != c.want {
				t.Fatalf("%s: the read answered %s, want %s", name, v.Outcome, c.want)
			}
			vectors = append(vectors, v)
		}
	}
	return manifestHostCorpus{
		Note: "Well-known document host corpus, produced by driving each sdk/go face that reads " +
			"/.well-known/fora.json, and the WBA directory reader given a bare host, through a " +
			"recording client; go/py/ts all replay it and must match every row. outcome is the " +
			"read's decision: accepted rows dial https://expected_host followed by path; a host the " +
			"wire's host rule refuses is refused:invalid_host, dials nothing, and its expected_host " +
			"is empty",
		Vectors: vectors,
	}
}

// TestGenerateManifestHostVectors emits the manifest-host corpus. It asserts the committed
// file is byte-identical to a fresh emit; a mismatch leaves a .got file beside the corpus
// (vectorio.Check).
func TestGenerateManifestHostVectors(t *testing.T) {
	t.Parallel()
	vectorio.Require(t, filepath.Join("testdata", "manifest-host-vectors.json"), buildManifestHostCorpus(t))
}
