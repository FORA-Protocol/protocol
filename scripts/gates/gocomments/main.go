// Command gocomments reads Go sources with the standard library's scanner and prints,
// for each one, its comments and its code. scripts/gates/lexers.py runs it for the
// inline-suppression gate, so the gate reads a suppression form only where the Go
// scanner finds a comment, never inside a string or rune literal.
//
// It is a module of its own, with no requirements: it needs only the standard library.
//
// Input, on stdin: a JSON array of {"name": path, "text": source}.
// Output, on stdout: a JSON array, in the same order, of {"name": path, "comments":
// [{"line": line, "text": text}, ...], "code": text}. A comment that spans lines is
// one entry per line, each with its 1-based line number. "code" is the
// source with every comment and every string, rune and raw-string literal replaced
// by spaces, newlines kept, so its lines are the source's lines.
//
// Exit: 0, or 2 when the input is not that JSON or a source does not scan.
package main

import (
	"encoding/json"
	"fmt"
	"go/scanner"
	"go/token"
	"os"
	"strings"
)

type source struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// comment is one line of a comment: its 1-based line number and its text.
type comment struct {
	Line int    `json:"line"`
	Text string `json:"text"`
}

type lexed struct {
	Name     string    `json:"name"`
	Comments []comment `json:"comments"`
	Code     string    `json:"code"`
}

func main() {
	var sources []source
	if err := json.NewDecoder(os.Stdin).Decode(&sources); err != nil {
		fail(fmt.Errorf("reading the sources: %w", err))
	}
	out := make([]lexed, 0, len(sources))
	for _, s := range sources {
		l, err := lex(s)
		if err != nil {
			fail(err)
		}
		out = append(out, l)
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		fail(err)
	}
}

// lex scans one source and returns its comments, line by line, and its code.
func lex(s source) (lexed, error) {
	fset := token.NewFileSet()
	src := []byte(s.Text)
	file := fset.AddFile(s.Name, -1, len(src))
	var errs scanner.ErrorList
	var sc scanner.Scanner
	sc.Init(file, src, errs.Add, scanner.ScanComments)
	code := []byte(s.Text)
	out := lexed{Name: s.Name, Comments: []comment{}}
	for {
		pos, tok, lit := sc.Scan()
		if tok == token.EOF {
			break
		}
		if tok != token.COMMENT && tok != token.STRING && tok != token.CHAR {
			continue
		}
		start := file.Offset(pos)
		stop := end(src, start, lit)
		blank(code, start, stop)
		if tok == token.COMMENT {
			line := file.Line(pos)
			for i, part := range strings.Split(s.Text[start:stop], "\n") {
				out.Comments = append(out.Comments, comment{Line: line + i, Text: part})
			}
		}
	}
	if err := errs.Err(); err != nil {
		return lexed{}, err
	}
	out.Code = string(code)
	return out, nil
}

// end returns the offset in src just past the literal or comment that starts at
// start. The scanner drops carriage returns from a comment's and a raw string's
// text, so for those the end is found in src; any other literal is one line, and
// its text is its source.
func end(src []byte, start int, lit string) int {
	var opening, closing string
	switch {
	case strings.HasPrefix(lit, "//"):
		opening, closing = "//", "\n"
	case strings.HasPrefix(lit, "/*"):
		opening, closing = "/*", "*/"
	case strings.HasPrefix(lit, "`"):
		opening, closing = "`", "`"
	default:
		return start + len(lit)
	}
	from := start + len(opening)
	at := strings.Index(string(src[from:]), closing)
	switch {
	case at < 0:
		return len(src)
	case closing == "\n":
		return from + at
	default:
		return from + at + len(closing)
	}
}

// blank replaces code[start:end] with spaces, keeping its newlines.
func blank(code []byte, start, end int) {
	for i := start; i < end; i++ {
		if code[i] != '\n' {
			code[i] = ' '
		}
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "comments:", err)
	os.Exit(2)
}
