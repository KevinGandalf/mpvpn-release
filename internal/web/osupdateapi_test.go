package web

import (
	"errors"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/osupdate"
)

type fakeOSUpdate struct {
	st   osupdate.State
	jobs []osupdate.Job
	plan string
}

func (f *fakeOSUpdate) State() osupdate.State      { return f.st }
func (f *fakeOSUpdate) Start(j osupdate.Job) error { f.jobs = append(f.jobs, j); return nil }
func (f *fakeOSUpdate) Plan(at string) error {
	if at == "bad" {
		return errors.New("planned time: YYYY-MM-DD HH:MM")
	}
	f.plan = at
	return nil
}

func TestOSUpdateAPI(t *testing.T) {
	s := testAdmin(t)
	if rr := call(t, s.handleOSUpdate, "GET", "/api/osupdate", ""); rr.Code != 503 {
		t.Fatalf("without manager: %d", rr.Code)
	}
	if s.osUpdateBrief() != nil {
		t.Fatal("brief without manager")
	}
	f := &fakeOSUpdate{st: osupdate.State{Supported: true, Result: &osupdate.Result{}}}
	s.osUpdate = f
	if s.osUpdateBrief() != nil {
		t.Fatal("banner although nothing waits")
	}
	f.st.Result.Packages = []osupdate.Package{{Name: "openssl", Security: true}, {Name: "vim"}}
	if b := s.osUpdateBrief(); b == nil || b.Waiting != 2 || b.Security != 1 {
		t.Fatalf("brief %+v", b)
	}
	if rr := call(t, s.handleOSUpdate, "GET", "/api/osupdate", ""); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"openssl"`) {
		t.Fatalf("get: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleOSUpdateAction, "GET", "/api/osupdate/reboot", ""); rr.Code != 405 || len(f.jobs) != 0 {
		t.Fatalf("GET must not reboot: %d", rr.Code)
	}
	for _, a := range []string{"check", "apply", "reboot"} {
		if rr := call(t, s.handleOSUpdateAction, "POST", "/api/osupdate/"+a, ""); rr.Code != 200 {
			t.Fatalf("%s: %d", a, rr.Code)
		}
	}
	if len(f.jobs) != 3 || f.jobs[1] != (osupdate.Job{Kind: osupdate.JobInstall}) {
		t.Fatalf("jobs %v", f.jobs)
	}
	if rr := call(t, s.handleOSUpdateAction, "POST", "/api/osupdate/plan", `{"at":"2026-12-30T03:00"}`); rr.Code != 200 || f.plan != "2026-12-30T03:00" {
		t.Fatalf("plan: %d %q", rr.Code, f.plan)
	}
	if rr := call(t, s.handleOSUpdateAction, "POST", "/api/osupdate/plan", `{"at":"bad"}`); rr.Code != 409 {
		t.Fatalf("bad plan: %d", rr.Code)
	}
	if rr := call(t, s.handleOSUpdateAction, "POST", "/api/osupdate/format", ""); rr.Code != 404 {
		t.Fatalf("unknown action: %d", rr.Code)
	}
}
