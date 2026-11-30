package web

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/providers"
)

func TestProviderAccountAPI(t *testing.T) {
	s := testAdmin(t)
	s.providers = providers.NewManager(s.store, nil, func(string) (bool, bool) { return false, false })
	priv, _ := providers.NewKey()
	// Surfshark checks offline (format only): key first …
	if rr := call(t, s.handleProviderAccount, "PUT", "/api/providers/account", `{"provider":"surfshark","private_key":"`+priv+`","_wgkey":"injected"}`); rr.Code != 200 {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	if v, _ := s.store.GetSecret("provider_surfshark__wgkey"); v != "" {
		t.Fatal("internal keys must not come from the request")
	}
	// … then the service credentials; the empty secret keeps the stored key
	if rr := call(t, s.handleProviderAccount, "PUT", "/api/providers/account", `{"provider":"surfshark","private_key":"","username":"svc","password":"pw"}`); rr.Code != 200 {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	a, ok := s.providers.Account("surfshark")
	if !ok || a["private_key"] != priv || a["username"] != "svc" {
		t.Fatalf("stored %v %v", ok, a)
	}
	rr := call(t, s.handleProviders, "GET", "/api/providers", "")
	var got struct {
		Providers []struct {
			ID        string   `json:"id"`
			Stored    []string `json:"stored"`
			Protocols []string `json:"protocols"`
		} `json:"providers"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &got)
	found := false
	for _, p := range got.Providers {
		if p.ID == "surfshark" {
			found = true
			if strings.Join(p.Stored, ",") != "private_key,username,password" || len(p.Protocols) != 4 {
				t.Fatalf("%+v", p)
			}
		}
	}
	if !found || strings.Contains(rr.Body.String(), priv) || strings.Contains(rr.Body.String(), `"pw"`) {
		t.Fatalf("listing: %s", rr.Body)
	}
	// clear_<field> removes one part
	if rr := call(t, s.handleProviderAccount, "PUT", "/api/providers/account", `{"provider":"surfshark","username":"svc","password":"","clear_private_key":"1"}`); rr.Code != 200 {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	if a, _ := s.providers.Account("surfshark"); a["private_key"] != "" || a["password"] != "pw" {
		t.Fatalf("after clear: %v", a)
	}
	if rr := call(t, s.handleProviderAccount, "PUT", "/api/providers/account", `{"provider":"nope"}`); rr.Code != 400 {
		t.Fatalf("unknown provider: %d", rr.Code)
	}
}
