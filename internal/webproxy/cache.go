package webproxy

import (
	"bytes"
	"container/list"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// cache is a shared HTTP cache (RFC 9111) in RAM; nothing is ever written to
// disk. It is deliberately strict: only complete 200 answers to plain GETs
// without cookies or credentials are kept, and an answer without an explicit
// lifetime is asked for again (If-None-Match/If-Modified-Since) every time.
type cache struct {
	mu      sync.Mutex
	max     int64
	size    int64 // stored
	pending int64 // being collected right now
	lru     *list.List
	items   map[string]*list.Element
	now     func() time.Time
}

type entry struct {
	key    string
	header http.Header
	body   []byte
	vary   map[string]string // request headers the answer depends on
	born   time.Time         // moment the answer had age 0
	fresh  time.Duration     // lifetime counted from born
}

const entryOverhead = 1024 // bookkeeping

// cost counts the headers too: a server may send many and long ones.
func (e *entry) cost() int64 {
	n := len(e.body) + len(e.key) + entryOverhead
	for k, vs := range e.header {
		for _, v := range vs {
			n += len(k) + len(v) + 32
		}
	}
	for k, v := range e.vary {
		n += len(k) + len(v) + 32
	}
	return int64(n)
}

func newCache() *cache {
	return &cache{lru: list.New(), items: map[string]*list.Element{}, now: time.Now}
}

// resize sets the limit in bytes (0 empties the cache and switches it off).
func (c *cache) resize(max int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.max = max
	c.trim()
}

func (c *cache) purge() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lru.Init()
	c.items, c.size = map[string]*list.Element{}, 0
}

func (c *cache) stats() (size, max int64, n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.size, c.max, len(c.items)
}

func (c *cache) trim() {
	for c.size > c.max && c.lru.Len() > 0 {
		c.drop(c.lru.Back())
	}
}

func (c *cache) drop(el *list.Element) {
	e := c.lru.Remove(el).(*entry)
	delete(c.items, e.key)
	c.size -= e.cost()
}

func (c *cache) remove(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el := c.items[key]; el != nil {
		c.drop(el)
	}
}

// get returns the entry for r, whether it is still fresh, or nil.
func (c *cache) get(key string, r *http.Request) (*entry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el := c.items[key]
	if el == nil {
		return nil, false
	}
	e := el.Value.(*entry)
	for h, v := range e.vary {
		if joined(r.Header, h) != v {
			return nil, false
		}
	}
	c.lru.MoveToFront(el)
	return e, c.now().Sub(e.born) < e.fresh
}

func (c *cache) put(e *entry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el := c.items[e.key]; el != nil {
		c.drop(el)
	}
	if e.cost() > c.max {
		return
	}
	c.items[e.key] = c.lru.PushFront(e)
	c.size += e.cost()
	c.trim()
}

// reserve books n bytes of a body being collected. All collections together
// stay below a quarter of the cache, so many parallel downloads cannot fill
// the memory of a small box.
func (c *cache) reserve(n int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending+n > c.max/4 {
		return false
	}
	c.pending += n
	return true
}

func (c *cache) unreserve(n int64) {
	c.mu.Lock()
	c.pending -= n
	c.mu.Unlock()
}

func joined(h http.Header, k string) string { return strings.Join(h.Values(k), ", ") }

// directives parses Cache-Control ("max-age=60, public").
func directives(h http.Header) map[string]string {
	out := map[string]string{}
	for _, p := range strings.Split(joined(h, "Cache-Control"), ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
		if k != "" {
			out[strings.ToLower(k)] = strings.Trim(v, `"`)
		}
	}
	return out
}

// usable reports whether r may be answered from the cache or stored at all.
func usable(r *http.Request) bool {
	if r.Method != http.MethodGet || r.URL.User != nil { // http://user:password@…
		return false
	}
	for _, h := range []string{"Authorization", "Cookie", "Range", "Upgrade", "If-Match", "If-None-Match",
		"If-Modified-Since", "If-Unmodified-Since", "If-Range"} {
		if r.Header.Get(h) != "" {
			return false
		}
	}
	_, noStore := directives(r.Header)["no-store"]
	return !noStore
}

// wantsFresh: the client insists on asking the server (reload button) or does
// not take an answer of this age.
func wantsFresh(r *http.Request, age time.Duration) bool {
	d := directives(r.Header)
	if v, has := d["max-age"]; has {
		if n, err := strconv.ParseInt(v, 10, 32); err != nil || age >= time.Duration(n)*time.Second {
			return true
		}
	}
	_, noCache := d["no-cache"]
	return noCache || strings.EqualFold(r.Header.Get("Pragma"), "no-cache")
}

// lifetime reads how long an answer may be reused. ok = may be stored.
func lifetime(h http.Header, now time.Time) (born time.Time, fresh time.Duration, ok bool) {
	d := directives(h)
	for _, k := range []string{"no-store", "private", "no-cache"} {
		if _, bad := d[k]; bad {
			return now, 0, false
		}
	}
	if h.Get("Set-Cookie") != "" || strings.Contains(joined(h, "Vary"), "*") {
		return now, 0, false
	}
	born = now
	if age, err := strconv.ParseInt(h.Get("Age"), 10, 32); err == nil && age > 0 {
		born = now.Add(-time.Duration(age) * time.Second)
	}
	secs := func(k string) (time.Duration, bool) {
		v, has := d[k]
		if !has {
			return 0, false
		}
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil || n < 0 {
			return 0, true // unreadable = already stale
		}
		return time.Duration(n) * time.Second, true
	}
	if v, has := secs("s-maxage"); has {
		fresh = v
	} else if v, has := secs("max-age"); has {
		fresh = v
	} else if v := h.Get("Expires"); v != "" {
		if t, err := http.ParseTime(v); err == nil {
			date := now
			if dt, err := http.ParseTime(h.Get("Date")); err == nil {
				date = dt
			}
			fresh = max(0, t.Sub(date))
		}
	}
	validator := h.Get("ETag") != "" || h.Get("Last-Modified") != ""
	return born, fresh, validator || fresh > 0
}

// response builds an answer from the cache.
func (e *entry) response(r *http.Request, now time.Time) *http.Response {
	h := e.header.Clone()
	h.Set("Age", strconv.Itoa(int(max(0, now.Sub(e.born)).Seconds())))
	return &http.Response{Status: "200 OK", StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: h, Body: io.NopCloser(bytes.NewReader(e.body)), ContentLength: int64(len(e.body)), Request: r}
}

// roundTrip answers r from the cache or through next. hit reports an answer
// whose body came from the cache.
func (c *cache) roundTrip(key string, r *http.Request, next http.RoundTripper) (resp *http.Response, hit bool, err error) {
	if _, limit, _ := c.stats(); limit == 0 {
		resp, err = next.RoundTrip(r)
		return resp, false, err
	}
	if !usable(r) {
		resp, err = next.RoundTrip(r)
		if err == nil && resp.StatusCode < 400 {
			switch r.Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
			default:
				c.remove(key) // the resource was probably changed
			}
		}
		return resp, false, err
	}
	old, fresh := c.get(key, r)
	if old != nil && fresh && !wantsFresh(r, c.now().Sub(old.born)) {
		return old.response(r, c.now()), true, nil
	}
	out := r
	if old != nil {
		et, lm := old.header.Get("ETag"), old.header.Get("Last-Modified")
		if et != "" || lm != "" {
			out = r.Clone(r.Context())
			if et != "" {
				out.Header.Set("If-None-Match", et)
			}
			if lm != "" {
				out.Header.Set("If-Modified-Since", lm)
			}
		}
	}
	resp, err = next.RoundTrip(out)
	if err != nil {
		return nil, false, err
	}
	if resp.StatusCode == http.StatusNotModified && out != r {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		e := *old // entries are shared: replace, never change
		e.header = old.header.Clone()
		for k, v := range resp.Header {
			if k != "Content-Length" && k != "Content-Encoding" && k != "Transfer-Encoding" && k != "Connection" {
				e.header[k] = v
			}
		}
		if _, private := directives(resp.Header)["no-store"]; private {
			c.remove(key)
		} else if born, life, ok := lifetime(e.header, c.now()); ok {
			e.born, e.fresh = born, life
			e.header.Del("Age") // counted from born
			c.put(&e)
		} else {
			c.remove(key)
		}
		return e.response(r, c.now()), true, nil
	}
	c.collect(key, r, resp)
	return resp, false, nil
}

// collect stores resp once its body has been read completely.
func (c *cache) collect(key string, r *http.Request, resp *http.Response) {
	if resp.StatusCode != http.StatusOK || resp.Uncompressed {
		return
	}
	born, fresh, ok := lifetime(resp.Header, c.now())
	if !ok {
		return
	}
	if _, limit, _ := c.stats(); resp.ContentLength > limit/4 {
		return
	}
	h := resp.Header.Clone()
	for _, f := range strings.Split(joined(h, "Connection"), ",") {
		h.Del(strings.TrimSpace(f))
	}
	for _, k := range []string{"Connection", "Keep-Alive", "Proxy-Connection", "Proxy-Authenticate", "Trailer", "Transfer-Encoding", "Upgrade", "Age"} {
		h.Del(k)
	}
	e := &entry{key: key, header: h, born: born, fresh: fresh, vary: map[string]string{}}
	for _, k := range strings.Split(joined(h, "Vary"), ",") {
		if k = strings.TrimSpace(k); k != "" {
			e.vary[k] = joined(r.Header, k)
		}
	}
	resp.Body = &collector{ReadCloser: resp.Body, c: c, e: e, want: resp.ContentLength}
}

// collector copies a body on its way to the client.
type collector struct {
	io.ReadCloser
	c        *cache
	e        *entry // nil = gave up or done
	want     int64
	reserved int64
}

func (b *collector) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if b.e != nil && n > 0 {
		if b.c.reserve(int64(n)) {
			b.reserved += int64(n)
			b.e.body = append(b.e.body, p[:n]...)
		} else {
			b.stop()
		}
	}
	if b.e != nil && err != nil {
		if errors.Is(err, io.EOF) && (b.want < 0 || b.want == int64(len(b.e.body))) {
			e := b.e
			e.body = bytes.Clone(e.body) // drop the spare capacity
			b.stop()
			b.c.put(e)
		} else {
			b.stop()
		}
	}
	return n, err
}

func (b *collector) Close() error { b.stop(); return b.ReadCloser.Close() }

func (b *collector) stop() {
	b.e = nil
	if b.reserved > 0 {
		b.c.unreserve(b.reserved)
		b.reserved = 0
	}
}
