package harness

import (
	"bytes"
	"log/slog"
	"sync"
)

// Logs collects, as text lines, what a logger an SDK component is given writes, for
// the tests that the component logs a refusal. It is safe for concurrent use, so a
// component may log from any goroutine. Its zero value is ready to use.
type Logs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// Logger is a logger that writes every record, of any level, to l. When l is nil it is
// a logger that drops every record, for a test that checks no log.
func (l *Logs) Logger() *slog.Logger {
	if l == nil {
		return slog.New(slog.DiscardHandler)
	}
	return slog.New(slog.NewTextHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// Write appends p to what l holds.
func (l *Logs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// String returns every line l holds.
func (l *Logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}
