package logging

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Entry is one log record kept in the RAM ring buffer. It holds only what the
// admin UI needs to show a line: the time, the level, the message and the
// record's attributes rendered as key/value strings. Nothing is ever written
// to disk.
type Entry struct {
	Time    time.Time         `json:"time"`
	Level   string            `json:"level"`
	Message string            `json:"message"`
	Attrs   map[string]string `json:"attrs,omitempty"`
}

// ringSizeDefault is the fallback ring-buffer capacity when none is given. It
// mirrors config.ringSizeDefault (and the audit ring precedent, auditMax=500);
// the logging package keeps its own copy to avoid an import cycle.
const ringSizeDefault = 500

// ringState is the shared, mutable ring buffer. All handlers derived with
// WithAttrs/WithGroup point at the same ringState, so records written through
// any of them land in the same buffer and are seen by Entries(). It is
// concurrency-safe (sync.Mutex) and never writes to disk.
type ringState struct {
	mu   sync.Mutex
	cap  int
	buf  []Entry
	next int // index of the next write (and of the oldest entry once full)
	full bool
}

func (s *ringState) store(e Entry) {
	s.mu.Lock()
	s.buf[s.next] = e
	s.next = (s.next + 1) % s.cap
	if s.next == 0 {
		s.full = true
	}
	s.mu.Unlock()
}

func (s *ringState) entries() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.full {
		out := make([]Entry, s.next)
		copy(out, s.buf[:s.next])
		return out
	}
	out := make([]Entry, 0, s.cap)
	out = append(out, s.buf[s.next:]...)
	out = append(out, s.buf[:s.next]...)
	return out
}

// RingHandler is a slog.Handler that keeps at most a fixed number of recent
// records in memory (a ring buffer: the oldest is overwritten once full). It
// is concurrency-safe. It does not write anywhere itself; install it next to
// the stdout handler (see Setup) so stdout logging is preserved.
type RingHandler struct {
	state *ringState
	attrs []slog.Attr
	group string
}

// NewRingHandler returns a ring handler keeping at most capacity entries. A
// capacity <= 0 falls back to the default size.
func NewRingHandler(capacity int) *RingHandler {
	if capacity <= 0 {
		capacity = ringSizeDefault
	}
	return &RingHandler{state: &ringState{cap: capacity, buf: make([]Entry, capacity)}}
}

// Enabled always returns true: the ring records every level it is handed. The
// level gate is applied by the fan-out handler in Setup, so the ring mirrors
// exactly what stdout logging shows.
func (h *RingHandler) Enabled(_ context.Context, _ slog.Level) bool { return true }

// Handle stores one record in the ring, overwriting the oldest once full.
func (h *RingHandler) Handle(_ context.Context, r slog.Record) error {
	var attrs map[string]string
	add := func(a slog.Attr, group string) {
		if attrs == nil {
			attrs = map[string]string{}
		}
		key := a.Key
		if group != "" {
			key = group + "." + key
		}
		attrs[key] = a.Value.Resolve().String()
	}
	for _, a := range h.attrs {
		add(a, "")
	}
	r.Attrs(func(a slog.Attr) bool {
		add(a, h.group)
		return true
	})
	h.state.store(Entry{
		Time:    r.Time,
		Level:   r.Level.String(),
		Message: r.Message,
		Attrs:   attrs,
	})
	return nil
}

// WithAttrs returns a handler that adds the given attributes to every record,
// sharing the same underlying ring buffer.
func (h *RingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	merged := make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	merged = append(merged, h.attrs...)
	for _, a := range attrs {
		if h.group != "" {
			a.Key = h.group + "." + a.Key
		}
		merged = append(merged, a)
	}
	return &RingHandler{state: h.state, attrs: merged, group: h.group}
}

// WithGroup returns a handler that prefixes attribute keys with name, sharing
// the same underlying ring buffer.
func (h *RingHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	g := name
	if h.group != "" {
		g = h.group + "." + name
	}
	return &RingHandler{state: h.state, attrs: h.attrs, group: g}
}

// Entries returns a copy of the stored log entries, oldest first. The returned
// slice is independent of the ring, so callers can read it safely.
func (h *RingHandler) Entries() []Entry { return h.state.entries() }
