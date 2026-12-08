package harness

import (
	"fmt"
	"testing"
)

// failure is what a recording testing.TB panics with when the code under test fails it
// with Fatal or Fatalf.
type failure struct{ msg string }

// recorder is a testing.TB that records a failure instead of failing the test. A Fatal
// stops the code that called it; an Error is kept. Its cleanups run when the check ends.
// Every other method is the real test's, so a check that reads its context or its name
// works as it does under the test.
type recorder struct {
	testing.TB
	errs     *[]string
	cleanups *[]func()
}

func (recorder) Helper() {}

func (recorder) Fatalf(format string, args ...any) {
	panic(failure{fmt.Sprintf(format, args...)})
}

func (recorder) Fatal(args ...any) {
	panic(failure{fmt.Sprint(args...)})
}

func (recorder) FailNow() {
	panic(failure{"FailNow"})
}

func (r recorder) Errorf(format string, args ...any) {
	*r.errs = append(*r.errs, fmt.Sprintf(format, args...))
}

func (r recorder) Error(args ...any) {
	*r.errs = append(*r.errs, fmt.Sprint(args...))
}

func (r recorder) Fail() { *r.errs = append(*r.errs, "Fail") }

func (r recorder) Cleanup(f func()) { *r.cleanups = append(*r.cleanups, f) }

// FailureOf runs check against a testing.TB that records a failure instead of failing
// tb, then runs the cleanups check registered, and returns the first message check or a
// cleanup failed with, or "" when none did. The cleanups run even when check panics with
// something that is not a failure. It is how a test shows that a check of the harness, or
// of the code that builds on it, refuses what it claims to refuse and says why.
func FailureOf(tb testing.TB, check func(testing.TB)) string {
	tb.Helper()
	var (
		errs     []string
		cleanups []func()
	)
	msg := func() string {
		defer func() {
			for i := len(cleanups) - 1; i >= 0; i-- {
				cleanups[i]()
			}
		}()
		return fatalOf(check, recorder{TB: tb, errs: &errs, cleanups: &cleanups})
	}()
	if msg == "" && len(errs) > 0 {
		return errs[0]
	}
	return msg
}

// fatalOf runs check and returns the message it failed with through Fatal, or "".
func fatalOf(check func(testing.TB), tb testing.TB) (msg string) {
	defer func() {
		if r := recover(); r != nil {
			f, ok := r.(failure)
			if !ok {
				panic(r)
			}
			msg = f.msg
		}
	}()
	check(tb)
	return ""
}
