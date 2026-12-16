package main

import (
	"bytes"
	"context"
	"io"
	"log"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	egressServiceName = "gray-egress"

	egressConfigErrorEvent            = "egress_config_error"
	egressFatalEvent                  = "egress_fatal"
	egressRootsLoadedEvent            = "egress_roots_loaded"
	egressHTTPServerErrorEvent        = "egress_http_server_error"
	egressProfilesWriteFailedEvent    = "egress_profiles_write_failed"
	egressSignInRecordsWriteFailEvent = "egress_signin_records_write_failed"

	httpErrorLogMaxBytes = 256
	httpErrorLogBurst    = 10
	httpErrorLogWindow   = 10 * time.Second
)

var (
	httpErrorHeaderSecretRE = regexp.MustCompile(`(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-goog-api-key)\s*[:=]\s*\S+(?:\s+\S+)?`)
	httpErrorTokenSecretRE  = regexp.MustCompile(`(?i)\b(bearer\s+\S+|sk-[a-z0-9_-]{8,}|ghp_[a-z0-9]{10,}|eyJ[a-z0-9_-]{10,}\.[a-z0-9_-]{10,}(?:\.[a-z0-9_-]*)?)`)
)

// newEgressSlog returns a JSON slog.Logger using the canonical Gray TEE envelope
// (ts, level, service, event) matching requestLog / egress_health.go.
func newEgressSlog(w io.Writer, now func() time.Time) *slog.Logger {
	if w == nil {
		w = io.Discard
	}
	clock := now
	if clock == nil {
		clock = time.Now
	}
	handler := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: slog.LevelInfo,
		ReplaceAttr: func(groups []string, attr slog.Attr) slog.Attr {
			if len(groups) > 0 {
				return attr
			}
			switch attr.Key {
			case slog.TimeKey:
				return slog.String("ts", logTimestamp(clock()))
			case slog.LevelKey:
				if lvl, ok := attr.Value.Any().(slog.Level); ok {
					return slog.String("level", strings.ToLower(lvl.String()))
				}
				return slog.String("level", strings.ToLower(attr.Value.String()))
			case slog.MessageKey:
				return slog.String("event", attr.Value.String())
			default:
				return attr
			}
		},
	})
	return slog.New(handler).With(slog.String("service", egressServiceName))
}

// sanitizeLogError collapses control characters, redacts header/token secrets,
// and bounds the message length so net/http diagnostics or startup errors never
// emit multiline logs or credential fragments.
func sanitizeLogError(raw string) string {
	cleaned := strings.Join(strings.Fields(raw), " ")
	if cleaned == "" {
		return ""
	}
	cleaned = httpErrorHeaderSecretRE.ReplaceAllString(cleaned, "$1=[redacted]")
	cleaned = httpErrorTokenSecretRE.ReplaceAllString(cleaned, "[redacted]")
	if len(cleaned) <= httpErrorLogMaxBytes {
		return cleaned
	}
	const suffix = "...(truncated)"
	cut := httpErrorLogMaxBytes - len(suffix)
	for cut > 0 && !utf8.RuneStart(cleaned[cut]) {
		cut--
	}
	return cleaned[:cut] + suffix
}

// emitEgressError emits one structured JSON error line to w.
func emitEgressError(w io.Writer, now func() time.Time, event string, err error) {
	if err == nil {
		return
	}
	newEgressSlog(w, now).Error(event, slog.String("error", sanitizeLogError(err.Error())))
}

// emitEgressLog formats one structured JSON log line and writes it to logger.
func emitEgressLog(logger *log.Logger, now func() time.Time, level slog.Level, event string, attrs ...any) {
	if logger == nil {
		return
	}
	var buf bytes.Buffer
	newEgressSlog(&buf, now).Log(context.Background(), level, event, attrs...)
	line := strings.TrimRight(buf.String(), "\r\n")
	if line != "" {
		logger.Print(line)
	}
}

type httpErrorLogWriter struct {
	mu         sync.Mutex
	slogger    *slog.Logger
	now        func() time.Time
	window     time.Duration
	burst      int
	windowAt   time.Time
	emitted    int
	suppressed uint64
}

func newHTTPServerErrorLog(w io.Writer, now func() time.Time) *log.Logger {
	return newHTTPServerErrorLogWithLimit(w, now, httpErrorLogBurst, httpErrorLogWindow)
}

func newHTTPServerErrorLogWithLimit(w io.Writer, now func() time.Time, burst int, window time.Duration) *log.Logger {
	clock := now
	if clock == nil {
		clock = time.Now
	}
	if burst <= 0 {
		burst = httpErrorLogBurst
	}
	if window <= 0 {
		window = httpErrorLogWindow
	}
	writer := &httpErrorLogWriter{
		slogger: newEgressSlog(w, clock),
		now:     clock,
		window:  window,
		burst:   burst,
	}
	return log.New(writer, "", 0)
}

func (w *httpErrorLogWriter) Write(p []byte) (int, error) {
	msg := sanitizeLogError(string(p))
	if msg == "" {
		return len(p), nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	now := w.now()
	if w.windowAt.IsZero() || now.Sub(w.windowAt) >= w.window {
		w.windowAt = now
		w.emitted = 0
	}
	if w.emitted >= w.burst {
		w.suppressed++
		return len(p), nil
	}
	w.emitted++
	suppressed := w.suppressed
	w.suppressed = 0

	level := slog.LevelWarn
	if strings.Contains(strings.ToLower(msg), "panic") {
		level = slog.LevelError
	}
	attrs := []any{slog.String("error", msg)}
	if suppressed > 0 {
		attrs = append(attrs, slog.Uint64("suppressed", suppressed))
	}
	w.slogger.Log(context.Background(), level, egressHTTPServerErrorEvent, attrs...)
	return len(p), nil
}
