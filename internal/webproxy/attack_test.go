package webproxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Requests an attacker in the LAN would craft by hand: spellings of local
// addresses, request smuggling, and answers put into the cache for others.
func TestCraftedRequests(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, r.Method+" "+r.Host+r.URL.Path+" "+string(b))
		mu.Unlock()
		w.Header().Set("Cache-Control", "max-age=60")
		fmt.Fprintf(w, "host=%s", r.Host)
	}))
	defer site.Close()
	p := newRig(t, site.Listener.Addr().String(), site.Listener.Addr().String(), nil)
	raw := func(req string) (int, string) {
		c, err := net.Dial("tcp", p.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = io.WriteString(c, req)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			return 0, err.Error()
		}
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for _, h := range []string{"127.0.0.1:443", "127.1:443", "2130706433:443", "0x7f.0.0.1:443", "0177.0.0.1:443", "[::ffff:127.0.0.1]:443",
		"[::1]:443", "[::ffff:192.168.1.1]:443", "0.0.0.0:443", "169.254.169.254:443", "100.64.0.1:443", "224.0.0.1:443", "255.255.255.255:443",
		"rebind.example:443", "localhost:443", "site.example%00.x:443", "site.example@127.0.0.1:443", "[fe80::1%25eth0]:443"} {
		if code, body := raw("CONNECT " + h + " HTTP/1.1\r\nHost: " + h + "\r\n\r\n"); code < 400 {
			t.Errorf("CONNECT %s: %d %s", h, code, body)
		}
	}
	// the Host header must not decide where an answer is filed in the cache
	if _, body := raw("GET http://site.example/a HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n"); body != "host=site.example" {
		t.Errorf("foreign Host header reached the server: %q", body)
	}
	mu.Lock()
	seen = nil
	mu.Unlock()
	for name, req := range map[string]string{
		"CL and TE":     "POST http://site.example/p HTTP/1.1\r\nHost: site.example\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: site.example\r\n\r\n",
		"two CL":        "POST http://site.example/p HTTP/1.1\r\nHost: site.example\r\nContent-Length: 4\r\nContent-Length: 40\r\n\r\nabcdGET /smuggled HTTP/1.1\r\n\r\n",
		"TE obfuscated": "POST http://site.example/p HTTP/1.1\r\nHost: site.example\r\nTransfer-Encoding: xchunked\r\nContent-Length: 4\r\n\r\nabcdGET /smuggled HTTP/1.1\r\n\r\n",
		"space":         "POST http://site.example/p HTTP/1.1\r\nHost: site.example\r\nTransfer-Encoding : chunked\r\nContent-Length: 4\r\n\r\nabcdGET /smuggled HTTP/1.1\r\n\r\n",
	} {
		raw(req)
		mu.Lock()
		for _, s := range seen {
			if strings.Contains(s, "smuggled") {
				t.Errorf("%s: %q reached the server", name, s)
			}
		}
		mu.Unlock()
	}
	for _, s := range []string{"GET ftp://site.example/ HTTP/1.1\r\nHost: a\r\n\r\n", "GET /etc/passwd HTTP/1.1\r\nHost: a\r\n\r\n", "GET http://site.example:22/ HTTP/1.1\r\nHost: a\r\n\r\n", "GET file:///etc/passwd HTTP/1.1\r\nHost: a\r\n\r\n"} {
		if code, _ := raw(s); code < 400 {
			t.Errorf("%q: %d", s, code)
		}
	}
}
