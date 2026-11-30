package web

import (
	"encoding/json"
	"testing"
)

func TestStatusBuildInfo(t *testing.T) {
	s := &AdminServer{version: "2026.11.30.2", commit: "abc1234", buildTime: "2026-11-30T18:00:00Z"}
	b, _ := json.Marshal(s.build())
	if string(b) != `{"version":"2026.11.30.2","commit":"abc1234","built":"2026-11-30T18:00:00Z"}` {
		t.Fatalf("build: %s", b)
	}
	b, _ = json.Marshal((&AdminServer{version: "dev"}).build())
	if string(b) != `{"version":"dev"}` {
		t.Fatalf("dev build: %s", b)
	}
}
