package logging

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
)

// parseLevel maps a config level string to a slog.Level (default: info).
func parseLevel(level string) slog.Level {
	switch strings.ToLower(level) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// Setup initializes the global slog logger with the given level and format.
// Format can be "json" or "text" (default).
func Setup(level, format string) {
	slog.SetDefault(slog.New(stdoutHandler(level, format)))
}

// SetupWithRing initializes the global slog logger like Setup and additionally
// installs an in-memory ring-buffer handler alongside the stdout handler, so
// recent log lines can be read from RAM (nothing is written to disk). ringSize
// is the ring capacity (<= 0 uses the default). It returns the ring handle for
// the admin UI to read from. Both handlers share the same level gate, so the
// ring mirrors exactly what stdout shows.
func SetupWithRing(level, format string, ringSize int) *RingHandler {
	ring := NewRingHandler(ringSize)
	fan := &fanout{level: parseLevel(level), handlers: []slog.Handler{stdoutHandler(level, format), ring}}
	slog.SetDefault(slog.New(fan))
	return ring
}

// stdoutHandler builds the text/json slog handler on os.Stdout.
func stdoutHandler(level, format string) slog.Handler {
	lvl := parseLevel(level)
	opts := &slog.HandlerOptions{
		Level:     lvl,
		AddSource: lvl == slog.LevelDebug,
	}
	var w io.Writer = os.Stdout
	if strings.ToLower(format) == "json" {
		return slog.NewJSONHandler(w, opts)
	}
	return slog.NewTextHandler(w, opts)
}

// fanout sends each record to several handlers (stdout and the RAM ring). The
// level gate is applied once here so every handler sees the same records.
type fanout struct {
	level    slog.Level
	handlers []slog.Handler
}

func (f *fanout) Enabled(_ context.Context, l slog.Level) bool { return l >= f.level }

func (f *fanout) Handle(ctx context.Context, r slog.Record) error {
	var firstErr error
	for _, h := range f.handlers {
		if h.Enabled(ctx, r.Level) {
			if err := h.Handle(ctx, r.Clone()); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (f *fanout) WithAttrs(attrs []slog.Attr) slog.Handler {
	next := make([]slog.Handler, len(f.handlers))
	for i, h := range f.handlers {
		next[i] = h.WithAttrs(attrs)
	}
	return &fanout{level: f.level, handlers: next}
}

func (f *fanout) WithGroup(name string) slog.Handler {
	next := make([]slog.Handler, len(f.handlers))
	for i, h := range f.handlers {
		next[i] = h.WithGroup(name)
	}
	return &fanout{level: f.level, handlers: next}
}
