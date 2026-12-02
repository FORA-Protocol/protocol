// Command gocomments reads Go sources with the standard library's scanner and prints
// where each one's comments are. scripts/gates/lexers.py runs it for the
// inline-suppression gate, so the gate reads a suppression form only where the Go
// scanner finds a comment, never inside a string, rune or raw-string literal.
//
// It is a module of its own, with no requirements: it needs only the standard library.
//
// Input, on stdin: a JSON array of {"name": path, "language": "go", "text": source}.
// Output, on stdout: a JSON array, in the same order, of {"name": path, "comments":
// [[start, end], ...], "literals": [], "unread": []}, each span in bytes of the source;
// lexers.py turns spans into lines. A span is the token's own text, so a //line
// directive, which the scanner applies to positions, changes nothing. No Go form is
// read in code, so the literal spans, which only blank code, stay empty, and the
// scanner reads all of a Go file, so none of it is unread.
//
// Exit: 0, or 2 when the input is not that JSON or a source does not scan: every file
// in scope compiles, so the gate refuses one that does not.
package main

import (
	"encoding/json"
	"fmt"
	"go/scanner"
	"go/token"
	"os"
)

type source struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// span is a token's start and end, in bytes of its source.
type span [2]int

type spans struct {
	Name     string `json:"name"`
	Comments []span `json:"comments"`
	Literals []span `json:"literals"`
	Unread   []span `json:"unread"`
}

func main() {
	var sources []source
	if err := json.NewDecoder(os.Stdin).Decode(&sources); err != nil {
		fail(fmt.Errorf("reading the sources: %w", err))
	}
	out := make([]spans, 0, len(sources))
	for _, s := range sources {
		found, err := scan(s)
		if err != nil {
			fail(err)
		}
		out = append(out, found)
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		fail(err)
	}
}

// scan returns the spans of a source's comments. A comment's text is its source text:
// the scanner leaves only a carriage return out of it, and the gate reads sources with
// universal newlines, so none reaches it.
func scan(s source) (spans, error) {
	src := []byte(s.Text)
	file := token.NewFileSet().AddFile(s.Name, -1, len(src))
	var errs scanner.ErrorList
	var sc scanner.Scanner
	sc.Init(file, src, errs.Add, scanner.ScanComments)
	out := spans{Name: s.Name, Comments: []span{}, Literals: []span{}, Unread: []span{}}
	for {
		pos, tok, lit := sc.Scan()
		if tok == token.EOF {
			break
		}
		if tok == token.COMMENT {
			start := file.Offset(pos)
			out.Comments = append(out.Comments, span{start, start + len(lit)})
		}
	}
	if err := errs.Err(); err != nil {
		return spans{}, err
	}
	return out, nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "gocomments:", err)
	os.Exit(2)
}
