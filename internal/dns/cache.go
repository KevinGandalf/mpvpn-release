package dns

import (
	"sync"
	"time"
)

// Cache is a simple TTL-based DNS response cache.
// It stores raw DNS response bytes keyed by the query name + type.
type Cache struct {
	mu         sync.RWMutex
	entries    map[string]*cacheEntry
	maxSize    int
	defaultTTL time.Duration
}

type cacheEntry struct {
	response  []byte
	expiresAt time.Time
}

// NewCache creates a DNS cache with the given max size and default TTL.
func NewCache(maxSize int, defaultTTL time.Duration) *Cache {
	if maxSize <= 0 {
		maxSize = 1024
	}
	if defaultTTL <= 0 {
		defaultTTL = 5 * time.Minute
	}
	c := &Cache{
		entries:    make(map[string]*cacheEntry, maxSize),
		maxSize:    maxSize,
		defaultTTL: defaultTTL,
	}
	// Start background eviction
	go c.evictLoop()
	return c
}

// Get returns a cached DNS response for the given key, or nil if not found/expired.
func (c *Cache) Get(key string) []byte {
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()

	if !ok {
		return nil
	}
	if time.Now().After(entry.expiresAt) {
		c.mu.Lock()
		delete(c.entries, key)
		c.mu.Unlock()
		return nil
	}
	return entry.response
}

// negativeTTL bounds how long "no such name" / "no records" answers are kept,
// so a name that starts resolving is picked up quickly.
const negativeTTL = 30 * time.Second

// Put stores a DNS response if it is cacheable: NOERROR or NXDOMAIN, not
// truncated, and not marked TTL 0. Positive answers live for their minimum
// record TTL (capped at 1h), negative ones for at most 30s. Failures such as
// SERVFAIL or REFUSED are never cached, so a short uplink hiccup does not make
// a domain unreachable for minutes.
func (c *Cache) Put(key string, response []byte) {
	ttl, ok := c.cacheTTL(response)
	if !ok {
		return
	}
	if ttl > 1*time.Hour {
		ttl = 1 * time.Hour
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// Evict oldest if at capacity
	if len(c.entries) >= c.maxSize {
		c.evictOne()
	}

	c.entries[key] = &cacheEntry{
		response:  append([]byte(nil), response...), // defensive copy
		expiresAt: time.Now().Add(ttl),
	}
}

// Size returns the current number of cached entries.
func (c *Cache) Size() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

// CacheKey generates a cache key from a DNS query packet.
// It uses the query name and type as the key.
func CacheKey(query []byte) string {
	if len(query) < 17 {
		return ""
	}
	// Extract QNAME
	i := 12
	var key []byte
	for i < len(query) {
		l := int(query[i])
		if l == 0 {
			key = append(key, 0)
			i++
			break
		}
		if l&0xC0 == 0xC0 {
			break
		}
		key = append(key, query[i])
		i++
		if i+l > len(query) {
			return ""
		}
		key = append(key, query[i:i+l]...)
		i += l
	}
	// Append QTYPE (2 bytes)
	if i+2 <= len(query) {
		key = append(key, query[i], query[i+1])
	}
	return string(key)
}

// cacheTTL decides whether a response may be cached and for how long.
func (c *Cache) cacheTTL(response []byte) (time.Duration, bool) {
	if len(response) < 12 {
		return 0, false
	}
	if response[2]&0x02 != 0 { // TC: truncated, the client will retry over TCP
		return 0, false
	}
	switch response[3] & 0x0F { // RCODE
	case 0, 3: // NOERROR, NXDOMAIN
	default: // SERVFAIL, REFUSED, ...: transient, never cache
		return 0, false
	}
	// Answer count is at bytes 6-7
	anCount := int(response[6])<<8 | int(response[7])
	if anCount == 0 { // NXDOMAIN or NODATA
		return min(c.defaultTTL, negativeTTL), true
	}

	// Skip header (12 bytes) and question section
	i := 12
	// Skip QNAME
	for i < len(response) {
		l := int(response[i])
		if l == 0 {
			i++
			break
		}
		if l&0xC0 == 0xC0 {
			i += 2
			break
		}
		i += 1 + l
	}
	// Skip QTYPE + QCLASS
	i += 4

	// Parse answer records to find minimum TTL
	var minTTL uint32
	found := false
	for n := 0; n < anCount && i < len(response); n++ {
		// Skip NAME (might be pointer)
		if i >= len(response) {
			break
		}
		if response[i]&0xC0 == 0xC0 {
			i += 2
		} else {
			for i < len(response) {
				l := int(response[i])
				if l == 0 {
					i++
					break
				}
				i += 1 + l
			}
		}
		// Need TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) = 10 bytes
		if i+10 > len(response) {
			break
		}
		ttl := uint32(response[i+4])<<24 | uint32(response[i+5])<<16 |
			uint32(response[i+6])<<8 | uint32(response[i+7])
		if !found || ttl < minTTL {
			minTTL, found = ttl, true
		}
		rdLen := int(response[i+8])<<8 | int(response[i+9])
		i += 10 + rdLen
	}

	if !found {
		return c.defaultTTL, true
	}
	if minTTL == 0 { // TTL 0 means "do not cache"
		return 0, false
	}
	return time.Duration(minTTL) * time.Second, true
}

func (c *Cache) evictOne() {
	var oldestKey string
	var oldestTime time.Time
	for k, v := range c.entries {
		if oldestKey == "" || v.expiresAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.expiresAt
		}
	}
	if oldestKey != "" {
		delete(c.entries, oldestKey)
	}
}

func (c *Cache) evictLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now()
		c.mu.Lock()
		for k, v := range c.entries {
			if now.After(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		c.mu.Unlock()
	}
}
