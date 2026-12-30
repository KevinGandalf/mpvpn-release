// Package providertest imitates the servers of Mullvad and IVPN for tests.
package providertest

import (
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/KevinGandalf/mpvpn-win/internal/core/providers"
)

const (
	MullvadAccount = "1234567890123456"
	IVPNAccount    = "i-ABCD-EFGH-JKLM"
	OTP            = "123456"
	serverKey      = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
)

// Server counts what it was asked for.
type Server struct {
	mu      sync.Mutex
	devices int // keys registered at Mullvad, sessions opened at IVPN
	changes int // keys replaced at IVPN
}

func (s *Server) Devices() int { s.mu.Lock(); defer s.mu.Unlock(); return s.devices }
func (s *Server) Changes() int { s.mu.Lock(); defer s.mu.Unlock(); return s.changes }

func (s *Server) count(n *int) int { s.mu.Lock(); defer s.mu.Unlock(); *n++; return *n }

type kem struct {
	PublicKeys []struct{ Alg, Key string } `json:"public_keys"`
}

func (k kem) answer() any {
	b, _ := base64.StdEncoding.DecodeString(k.PublicKeys[0].Key)
	ek, err := mlkem.NewEncapsulationKey1024(b)
	if err != nil {
		return nil
	}
	_, c := ek.Encapsulate()
	return map[string]any{"ciphers": []any{map[string]string{"alg": k.PublicKeys[0].Alg, "cipher": base64.StdEncoding.EncodeToString(c)}}}
}

// Start points the assistant at the imitation until the test ends.
func Start(t *testing.T) *Server {
	s := &Server{}
	m := http.NewServeMux()
	m.HandleFunc("/mullvad/relays", func(w http.ResponseWriter, _ *http.Request) {
		var l []any
		for i, c := range [][4]string{{"de", "Germany", "fra", "Frankfurt"}, {"de", "Germany", "fra", "Frankfurt"}, {"de", "Germany", "ber", "Berlin"}, {"se", "Sweden", "sto", "Stockholm"}} {
			l = append(l, map[string]any{"hostname": fmt.Sprintf("%s-%s-wg-00%d", c[0], c[2], i+1), "country_code": c[0], "country_name": c[1], "city_code": c[2], "city_name": c[3], "active": true, "owned": i == 1, "ipv4_addr_in": "127.0.0.1", "pubkey": serverKey})
		}
		json.NewEncoder(w).Encode(l)
	})
	m.HandleFunc("/mullvad/wg", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("account") != MullvadAccount {
			fmt.Fprint(w, "Account does not exist")
			return
		}
		fmt.Fprintf(w, "10.67.0.%d/32,fc00::1/128", s.count(&s.devices)+1)
	})
	m.HandleFunc("/ivpn/servers", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"wireguard":[{"gateway":"ch.gw.ivpn.net","country_code":"CH","country":"Switzerland","city":"Zurich","hosts":[
			{"hostname":"ch1.gw.ivpn.net","host":"127.0.0.1","public_key":%q,"load":40.2},{"hostname":"ch2.gw.ivpn.net","host":"127.0.0.1","public_key":%[1]q,"load":12.7}]}]}`, serverKey)
	})
	m.HandleFunc("/ivpn/new", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Username, Confirmation string
			KEM                    kem
		}
		json.NewDecoder(r.Body).Decode(&q)
		a := map[string]any{"status": 200, "token": "session"}
		switch {
		case q.Username != IVPNAccount:
			a = map[string]any{"status": 401}
		case q.Confirmation == "":
			a = map[string]any{"status": 70011}
		case q.Confirmation != OTP:
			a = map[string]any{"status": 70012}
		default:
			a["wireguard"] = map[string]any{"status": 200, "ip_address": fmt.Sprintf("172.16.1.%d", s.count(&s.devices)), "kem": q.KEM.answer()}
		}
		json.NewEncoder(w).Encode(a)
	})
	m.HandleFunc("/ivpn/set", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ KEM kem }
		json.NewDecoder(r.Body).Decode(&q)
		json.NewEncoder(w).Encode(map[string]any{"status": 200, "ip_address": fmt.Sprintf("172.16.2.%d", s.count(&s.changes)), "kem": q.KEM.answer()})
	})
	h := httptest.NewServer(m)
	t.Cleanup(h.Close)
	for v, p := range map[*string]string{&providers.MullvadRelays: "/mullvad/relays", &providers.MullvadWG: "/mullvad/wg", &providers.IVPNServers: "/ivpn/servers", &providers.IVPNSession: "/ivpn/new", &providers.IVPNKeySet: "/ivpn/set"} {
		old := *v
		*v = h.URL + p
		t.Cleanup(func() { *v = old })
	}
	return s
}
