package geo

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	i, err := parse([]byte(`{"ip":"185.209.196.143","city":"Frankfurt am Main","country":"DE","loc":"50.1155,8.6842","org":"AS39351 31173 Services AB"}`))
	if err != nil || i.Lat != 50.1155 || i.Lon != 8.6842 || i.Country != "DE" {
		t.Fatalf("%+v %v", i, err)
	}
	for _, bad := range []string{`{"ip":"1.2.3.4"}`, `{"ip":"1.2.3.4","loc":"95,0"}`, `nope`} {
		if _, err := parse([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// The lookup goes through the dialer it is given (the uplink), and Get never
// blocks: the first call returns nothing and fills the cache in the background.
func TestLocatorUsesPathDialer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ip":"86.38.98.9","city":"Berlin","country":"DE","loc":"52.52,13.40"}`))
	}))
	defer srv.Close()
	var used atomic.Int32
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		used.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	l := New()
	l.URL = srv.URL + "/json"
	if i, _ := l.Get("surfshark-ber", dial); i != nil {
		t.Fatal("first Get must not block on the lookup")
	}
	var got *Info
	for n := 0; n < 50 && got == nil; n++ {
		time.Sleep(20 * time.Millisecond)
		got, _ = l.Get("surfshark-ber", dial)
	}
	if got == nil || got.City != "Berlin" || used.Load() == 0 {
		t.Fatalf("got %+v, dialer used %d times", got, used.Load())
	}
}

func TestParseOtherServices(t *testing.T) {
	// ipapi.co
	i, err := parse([]byte(`{"ip":"169.150.209.170","city":"Frankfurt am Main","region":"Hesse","country":"DE","country_name":"Germany","latitude":50.11,"longitude":8.68,"org":"DataCamp Limited"}`))
	if err != nil || i.Lat != 50.11 || i.Country != "DE" || i.Org != "DataCamp Limited" {
		t.Fatalf("ipapi: %+v %v", i, err)
	}
	// ifconfig.co: "country" is the name, the code is country_iso
	i, err = parse([]byte(`{"ip":"169.150.209.170","country":"Germany","country_iso":"DE","region_name":"Hesse","city":"Frankfurt am Main","latitude":50.1,"longitude":8.7,"asn_org":"DataCamp Limited"}`))
	if err != nil || i.Country != "DE" || i.Region != "Hesse" || i.Org != "DataCamp Limited" {
		t.Fatalf("ifconfig: %+v %v", i, err)
	}
	if _, err := parse([]byte(`{"ip":"1.2.3.4","latitude":91,"longitude":0}`)); err == nil {
		t.Fatal("bad latitude accepted")
	}
}

// A rate-limited first service (HTTP 429, typical for shared VPN exit IPs)
// does not fail the lookup: the next service answers.
func TestLookupFallsBackOnRateLimit(t *testing.T) {
	limited := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rate limit", http.StatusTooManyRequests)
	}))
	defer limited.Close()
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ip":"169.150.209.170","city":"Frankfurt am Main","country":"DE","latitude":50.11,"longitude":8.68}`))
	}))
	defer ok.Close()
	ipOnly := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ip":"169.150.209.171"}`))
	}))
	defer ipOnly.Close()
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	oldS, oldI := Services, IPServices
	defer func() { Services, IPServices = oldS, oldI }()

	Services = []string{limited.URL + "/json", ok.URL + "/json"}
	i, err := Lookup(context.Background(), "", dial)
	if err != nil || i.IP != "169.150.209.170" || i.City != "Frankfurt am Main" {
		t.Fatalf("fallback: %+v %v", i, err)
	}

	// every geo service limited: ExitIP still finds the IP (no location)
	Services = []string{limited.URL + "/a", limited.URL + "/b"}
	IPServices = []string{limited.URL + "/c", ipOnly.URL + "/ip"}
	if _, err := Lookup(context.Background(), "", dial); err == nil || !strings.Contains(err.Error(), "HTTP 429") {
		t.Fatalf("all limited: %v", err)
	}
	i, err = ExitIP(context.Background(), dial)
	if err != nil || i.IP != "169.150.209.171" || i.Lat != 0 {
		t.Fatalf("ExitIP: %+v %v", i, err)
	}
	IPServices = []string{limited.URL + "/c"}
	if _, err := ExitIP(context.Background(), dial); err == nil {
		t.Fatal("ExitIP without any answer must fail")
	}
}
