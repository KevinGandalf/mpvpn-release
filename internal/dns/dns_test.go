package dns

import (
	"fmt"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestExtractDomain(t *testing.T) {
	tests := []struct {
		name  string
		query []byte
		want  string
	}{
		{
			name:  "simple A query for example.com",
			query: buildDNSQuery("example.com", 1),
			want:  "example.com",
		},
		{
			name:  "subdomain query",
			query: buildDNSQuery("www.google.com", 1),
			want:  "www.google.com",
		},
		{
			name:  "deep subdomain",
			query: buildDNSQuery("a.b.c.d.example.org", 1),
			want:  "a.b.c.d.example.org",
		},
		{
			name:  "too short",
			query: []byte{0, 1, 2, 3},
			want:  "",
		},
		{
			name:  "empty",
			query: nil,
			want:  "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ExtractDomain(tt.query)
			if got != tt.want {
				t.Errorf("ExtractDomain() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCacheBasic(t *testing.T) {
	c := NewCache(100, 5*time.Minute)

	key := "test-key"
	data := dnsResp(t, dns.RcodeSuccess, 300)

	// Miss
	if got := c.Get(key); got != nil {
		t.Errorf("Get(miss) = %v, want nil", got)
	}

	// Put + hit
	c.Put(key, data)
	if got := c.Get(key); got == nil {
		t.Error("Get(hit) = nil, want data")
	} else if len(got) != len(data) {
		t.Errorf("Get(hit) len = %d, want %d", len(got), len(data))
	}
}

func TestCacheExpiry(t *testing.T) {
	c := NewCache(100, 1*time.Millisecond)

	key := "expire-test"
	c.Put(key, dnsResp(t, dns.RcodeNameError, 0)) // negative: min(default 1ms, 30s)

	time.Sleep(5 * time.Millisecond)

	if got := c.Get(key); got != nil {
		t.Errorf("Get(expired) = %v, want nil", got)
	}
}

func TestCacheMaxSize(t *testing.T) {
	c := NewCache(3, 5*time.Minute)

	r := dnsResp(t, dns.RcodeSuccess, 300)
	c.Put("a", r)
	c.Put("b", r)
	c.Put("c", r)
	c.Put("d", r) // Should evict oldest

	if c.Size() > 3 {
		t.Errorf("cache size = %d, want <= 3", c.Size())
	}
}

func TestCacheKeyGeneration(t *testing.T) {
	query1 := buildDNSQuery("example.com", 1)  // A record
	query2 := buildDNSQuery("example.com", 28) // AAAA record
	query3 := buildDNSQuery("other.com", 1)

	key1 := CacheKey(query1)
	key2 := CacheKey(query2)
	key3 := CacheKey(query3)

	if key1 == "" {
		t.Error("CacheKey should not be empty")
	}
	if key1 == key2 {
		t.Error("different record types should have different keys")
	}
	if key1 == key3 {
		t.Error("different domains should have different keys")
	}
}

// buildDNSQuery creates a minimal DNS query packet for testing.
func buildDNSQuery(domain string, qtype uint16) []byte {
	// DNS header (12 bytes)
	header := []byte{
		0x00, 0x01, // ID
		0x01, 0x00, // Flags: standard query
		0x00, 0x01, // QDCOUNT: 1
		0x00, 0x00, // ANCOUNT: 0
		0x00, 0x00, // NSCOUNT: 0
		0x00, 0x00, // ARCOUNT: 0
	}

	// Question section
	var question []byte
	labels := splitDomain(domain)
	for _, l := range labels {
		question = append(question, byte(len(l)))
		question = append(question, []byte(l)...)
	}
	question = append(question, 0x00)                        // Root label
	question = append(question, byte(qtype>>8), byte(qtype)) // QTYPE
	question = append(question, 0x00, 0x01)                  // QCLASS: IN

	return append(header, question...)
}

func splitDomain(domain string) []string {
	var parts []string
	current := ""
	for _, c := range domain {
		if c == '.' {
			if current != "" {
				parts = append(parts, current)
				current = ""
			}
		} else {
			current += string(c)
		}
	}
	if current != "" {
		parts = append(parts, current)
	}
	return parts
}

// dnsResp builds a packed response; ttl > 0 adds one A record with that TTL.
func dnsResp(t *testing.T, rcode int, ttl uint32) []byte {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion("example.org.", dns.TypeA)
	m.Response = true
	m.Rcode = rcode
	if rcode == dns.RcodeSuccess {
		rr, _ := dns.NewRR(fmt.Sprintf("example.org. %d IN A 192.0.2.1", ttl))
		m.Answer = append(m.Answer, rr)
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCacheSkipsFailuresAndHonorsTTL(t *testing.T) {
	c := NewCache(100, 5*time.Minute)
	c.Put("servfail", dnsResp(t, dns.RcodeServerFailure, 0))
	c.Put("refused", dnsResp(t, dns.RcodeRefused, 0))
	c.Put("ttl0", dnsResp(t, dns.RcodeSuccess, 0))
	for _, k := range []string{"servfail", "refused", "ttl0"} {
		if c.Get(k) != nil {
			t.Errorf("%s must not be cached", k)
		}
	}
	tc := dnsResp(t, dns.RcodeSuccess, 300)
	tc[2] |= 0x02 // TC bit
	c.Put("truncated", tc)
	if c.Get("truncated") != nil {
		t.Error("truncated response must not be cached")
	}
	c.Put("nx", dnsResp(t, dns.RcodeNameError, 0))
	c.mu.RLock()
	nx := c.entries["nx"]
	c.mu.RUnlock()
	if nx == nil || time.Until(nx.expiresAt) > negativeTTL {
		t.Fatalf("NXDOMAIN should be cached for at most %s", negativeTTL)
	}
}
