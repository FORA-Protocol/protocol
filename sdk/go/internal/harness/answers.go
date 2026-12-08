package harness

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Field is one header line: a name and a value. A name may repeat, and it is compared
// case-blind.
type Field struct{ Name, Value string }

type answerKind int

const (
	kindBody answerKind = iota
	kindStall
	kindReset
)

// Answer is what a peer sends back: a status, header lines and a body that is always
// bytes. The constructors decide the encoding, so no code infers it. Its methods return
// a changed copy.
type Answer struct {
	status int
	header []Field
	body   []byte
	kind   answerKind
	// declared, when above zero, is the Content-Length the answer states.
	declared int
	// delay is how long the answer waits before it is sent.
	delay time.Duration
	// noType keeps the server from sniffing a Content-Type when the answer has none.
	noType bool
}

// JSON answers 200 with value encoded as JSON, content type application/json.
// A value that does not encode is a bug of the test, and panics.
func JSON(value any) Answer {
	body, err := json.Marshal(value)
	if err != nil {
		panic("harness: JSON: " + err.Error())
	}
	return Bytes(body).WithHeader("Content-Type", "application/json")
}

// Bytes answers 200 with body, and no content type.
func Bytes(body []byte) Answer {
	return Answer{status: http.StatusOK, body: body}
}

// Redirect answers 302 with a Location of location.
func Redirect(location string) Answer {
	return Answer{status: http.StatusFound, header: []Field{{"Location", location}}}
}

// Stall sends 200 and after, then holds the connection open until the client goes.
func Stall(after []byte) Answer {
	return Answer{status: http.StatusOK, body: after, kind: kindStall}
}

// Reset closes the connection with no response.
func Reset() Answer {
	return Answer{kind: kindReset}
}

// WithStatus returns a with status.
func (a Answer) WithStatus(status int) Answer {
	a.status = status
	return a
}

// WithHeader returns a with one more header line. A repeated name is a repeated line.
func (a Answer) WithHeader(name, value string) Answer {
	a.header = append(a.header[:len(a.header):len(a.header)], Field{name, value})
	return a
}

// WithDeclaredLength returns a that states a Content-Length of n, whatever its body
// holds: the connection ends when the body does, so a client sees a body that is short
// of what was declared.
func (a Answer) WithDeclaredLength(n int) Answer {
	a.declared = n
	return a
}

// WithoutContentType returns a that carries no Content-Type line at all: the server is
// told not to sniff one from the body, as it does for an answer that names none.
func (a Answer) WithoutContentType() Answer {
	a.noType = true
	return a
}

// After returns a that waits d before it is sent.
func (a Answer) After(d time.Duration) Answer {
	a.delay = d
	return a
}

// serve sends a to w, for the request r.
func (a Answer) serve(w http.ResponseWriter, r *http.Request) {
	if a.delay > 0 {
		select {
		case <-time.After(a.delay):
		case <-r.Context().Done():
			return
		}
	}
	if a.kind == kindReset {
		reset(w)
		return
	}
	h := w.Header()
	for _, f := range a.header {
		if strings.EqualFold(f.Name, "Content-Length") {
			continue
		}
		h.Add(f.Name, f.Value)
	}
	if a.noType {
		h["Content-Type"] = nil
	}
	if a.declared > 0 {
		h.Set("Content-Length", strconv.Itoa(a.declared))
	}
	w.WriteHeader(a.status)
	_, _ = w.Write(a.body)
	if a.kind == kindStall {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}
}

// reset closes the connection under w without a response.
func reset(w http.ResponseWriter) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}
