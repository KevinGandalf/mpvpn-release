package webproxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Plain HTTP must end like tunnels do when a network loses its permission or
// the proxy stops: downloads and upgraded (WebSocket) connections.
func TestRunningHTTPEndsWithThePermission(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "" {
			c, rw, _ := w.(http.Hijacker).Hijack()
			defer c.Close()
			fmt.Fprint(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
			io.Copy(c, rw)
			return
		}
		fmt.Fprint(w, "first")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	for _, how := range []string{"network", "off", "close"} {
		for _, kind := range []string{"download", "upgrade"} {
			var o Options
			r := newRig(t, host(srv), "", func(x *Options) { x.Proxy.Networks = []string{"lan"}; o = *x })
			c, err := net.Dial("tcp", r.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			hdr := ""
			if kind == "upgrade" {
				hdr = "Connection: Upgrade\r\nUpgrade: echo\r\n"
			}
			fmt.Fprintf(c, "GET http://site.example/ HTTP/1.1\r\nHost: site.example\r\n%s\r\n", hdr)
			br := bufio.NewReader(c)
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "upgrade" {
				fmt.Fprint(c, "ping\n")
				if s, err := br.ReadString('\n'); err != nil || s != "ping\n" || resp.StatusCode != 101 {
					t.Fatalf("upgrade: %v %q %d", err, s, resp.StatusCode)
				}
			}
			switch how {
			case "network":
				o.Proxy.Networks = []string{"10"}
				err = r.Apply(o)
			case "off":
				o.Proxy.Enabled = false
				err = r.Apply(o)
			case "close":
				r.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.Copy(io.Discard, br); err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					t.Errorf("%s survived %q", kind, how)
				}
			}
		}
	}
}

func TestConnectionLimitPerDevice(t *testing.T) {
	r := newRig(t, "", "", nil)
	var open []net.Conn
	defer func() {
		for _, c := range open {
			c.Close()
		}
	}()
	pac := func() bool {
		c, err := net.Dial("tcp", r.addr)
		if err != nil {
			return false
		}
		open = append(open, c)
		c.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprint(c, "GET /proxy.pac HTTP/1.1\r\nHost: x\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		return err == nil && resp.StatusCode == 200
	}
	for i := 0; i < maxConns; i++ {
		if !pac() {
			t.Fatalf("connection %d refused", i)
		}
	}
	if pac() {
		t.Error("no limit on idle connections")
	}
	for _, c := range open {
		c.Close()
	}
	open = nil
	for i := 0; ; i++ {
		if pac() {
			break
		}
		if i > 50 {
			t.Fatal("closed connections are still counted")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestPortOfAnotherService(t *testing.T) {
	var o Options
	r := newRig(t, "", "", func(x *Options) { o = *x })
	o.PortUsedBy = "the admin interface"
	if err := r.Apply(o); err == nil || r.Status().Running || !strings.Contains(r.Status().Error, "admin interface") {
		t.Errorf("%v %+v", err, r.Status())
	}
}

func TestCacheCountsHeaders(t *testing.T) {
	big := strings.Repeat("x", 100<<10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=60")
		w.Header().Set("X-Big", big)
		if r.URL.Path == "/huge" {
			w.Header().Set("X-Big2", big+big)
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	r := newRig(t, host(srv), "", nil)
	r.get("http://site.example/a")
	if size := r.Status().CacheSize; size < 100<<10 {
		t.Errorf("100 KB of headers count as %d bytes", size)
	}
	if code, _, _ := r.get("http://site.example/huge"); code != 502 {
		t.Errorf("oversized headers = %d", code)
	}
}

func TestCacheRequestRules(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.Header().Set("Cache-Control", "max-age=600")
		w.Header().Set("Age", "100")
		fmt.Fprint(w, n)
	}))
	defer srv.Close()
	r := newRig(t, host(srv), "", nil)
	r.get("http://site.example/")
	if _, b, _ := r.get("http://site.example/", "Cache-Control", "max-age=300"); b != "1" {
		t.Errorf("young enough, but asked again: %s", b)
	}
	if _, b, _ := r.get("http://site.example/", "Cache-Control", "max-age=50"); b != "2" {
		t.Errorf("answer older than the client accepts: %s", b)
	}
	// credentials in the address: never stored
	before := r.Status().CacheEntries
	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", r.addr)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprint(c, "GET http://u:p@site.example/secret HTTP/1.1\r\nHost: site.example\r\nConnection: close\r\n\r\n")
		io.Copy(io.Discard, c)
		c.Close()
	}
	if got := r.Status().CacheEntries; got != before {
		t.Errorf("stored an answer to a login: %d entries, before %d", got, before)
	}
}
