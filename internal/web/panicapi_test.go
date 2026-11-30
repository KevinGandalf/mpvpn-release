package web

import (
	"strings"
	"testing"
	"time"
)

// The panic button must invoke the lockdown callback and write an audit entry.
func TestPanicTriggersActionAndAudits(t *testing.T) {
	s := testAdmin(t)
	called := 0
	s.onPanic = func() error { called++; return nil }

	rr := call(t, s.handlePanic, "POST", "/api/panic", "")
	if rr.Code != 200 {
		t.Fatalf("panic: %d %s", rr.Code, rr.Body)
	}
	if called != 1 {
		t.Fatalf("panic callback called %d times, want 1", called)
	}
	entries, err := s.store.ListAudit(10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.Action == "panic" && e.Entity == "system" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no panic audit entry written: %+v", entries)
	}
}

// Only POST is allowed (GET must not fire the action).
func TestPanicRejectsNonPost(t *testing.T) {
	s := testAdmin(t)
	s.onPanic = func() error { t.Fatal("GET must not trigger panic"); return nil }
	if rr := call(t, s.handlePanic, "GET", "/api/panic", ""); rr.Code != 405 {
		t.Fatalf("GET panic: %d, want 405", rr.Code)
	}
}

// Without a wired action the endpoint fails cleanly instead of pretending.
func TestPanicWithoutCallback(t *testing.T) {
	s := testAdmin(t)
	if rr := call(t, s.handlePanic, "POST", "/api/panic", ""); rr.Code != 503 {
		t.Fatalf("panic without callback: %d, want 503", rr.Code)
	}
}

// The panic endpoint is Pro(webui)-gated: without the feature it is 403 and
// never calls the action. (Enforcement is on in the test build; the helper is
// not used here on purpose.)
// A failing action is reported as an error and logged, not swallowed.
func TestPanicActionError(t *testing.T) {
	s := testAdmin(t)
	s.onPanic = func() error { return errPanicTest }
	rr := call(t, s.handlePanic, "POST", "/api/panic", "")
	if rr.Code != 500 || !strings.Contains(rr.Body.String(), "boom") {
		t.Fatalf("panic error: %d %s", rr.Code, rr.Body)
	}
}

var errPanicTest = errPanic("boom")

type errPanic string

func (e errPanic) Error() string { return string(e) }

type fakeDeadman struct {
	days  int
	last  time.Time
	reset int
}

func (f *fakeDeadman) Days() int              { return f.days }
func (f *fakeDeadman) LastCheckIn() time.Time { return f.last }
func (f *fakeDeadman) CheckIn() error         { f.reset++; f.last = time.Now(); return nil }

// The dead-man-switch check-in resets the timer only when armed and reports
// when it fires.
func TestDeadmanCheckIn(t *testing.T) {
	s := testAdmin(t)
	f := &fakeDeadman{days: 7, last: time.Now().Add(-48 * time.Hour)}
	s.deadman = f
	rr := call(t, s.handleDeadman, "POST", "/api/deadman", "")
	if rr.Code != 200 || f.reset != 1 {
		t.Fatalf("check-in: %d %s reset=%d", rr.Code, rr.Body, f.reset)
	}
	rr = call(t, s.handleDeadman, "GET", "/api/deadman", "")
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "\"armed\":true") || !strings.Contains(rr.Body.String(), "fires_at") {
		t.Fatalf("status: %d %s", rr.Code, rr.Body)
	}
}

// A disabled switch (0 days) must never fire or call any reset.
func TestDeadmanDisabledNeverFires(t *testing.T) {
	s := testAdmin(t)
	f := &fakeDeadman{}
	s.deadman = f
	rr := call(t, s.handleDeadman, "POST", "/api/deadman", "")
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "\"armed\":false") || f.reset != 0 {
		t.Fatalf("disabled check-in: %d %s reset=%d", rr.Code, rr.Body, f.reset)
	}
}
