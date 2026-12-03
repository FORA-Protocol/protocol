// Command gocomments reads Go sources with the standard library's scanner and prints
// where each one's comments and literals are. scripts/gates/lexers.py runs it.
//
// It is a module of its own, with no requirements: it needs only the standard library.
//
// Input, on stdin: a JSON array of {"name": path, "language": "go", "text": source}.
// Output, on stdout: a JSON array, in the same order, of {"name": path, "comments":
// [[start, end], ...], "literals": [[start, end], ...], "unread": []}, each span in
// bytes of the source. A comment's span is the token's own text, so a //line
// directive, which the scanner applies to positions, changes nothing. The scanner
// reads all of a Go file, so none of it is unread.
//
// Exit: 0; or 2, with each error on stderr as path:line:column: message, when a
// source does not scan; or 2 when the input is not that JSON.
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
		found, errs := scan(s)
		if len(errs) > 0 {
			for _, e := range errs {
				fmt.Fprintln(os.Stderr, e)
			}
			os.Exit(2)
		}
		out = append(out, found)
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		fail(err)
	}
}

// scan returns the spans of a source's comments and literals. A token's text is its
// source text: the scanner leaves only a carriage return out of a comment or a raw
// string, and scripts/gates/scope.py reads a CRLF as a newline and refuses any other
// carriage return, so none reaches it.
func scan(s source) (spans, scanner.ErrorList) {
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
		start := file.Offset(pos)
		switch tok {
		case token.COMMENT:
			out.Comments = append(out.Comments, span{start, start + len(lit)})
		case token.STRING, token.CHAR:
			out.Literals = append(out.Literals, span{start, start + len(lit)})
		default:
		}
	}
	return out, errs
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "gocomments:", err)
	os.Exit(2)
}
