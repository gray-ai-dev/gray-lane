package main

import (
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
	peerlinkServiceName = "gray-peerlink"

	peerlinkConfigErrorEvent       = "peerlink_config_error"
	peerlinkFatalEvent             = "peerlink_fatal"
	peerlinkListeningEvent         = "peerlink_listening"
	peerlinkStreamOpenEvent        = "peerlink_stream_open"
	peerlinkDirectDialBenchedEvent = "peerlink_direct_dial_benched"
	peerlinkHTTPServerErrorEvent   = "peerlink_http_server_error"
	peerlinkFrontAcceptEvent       = "peerlink_front_accept"
	peerlinkFrontCountsEvent       = "peerlink_front_counts"
	peerlinkFrontSetEvent          = "peerlink_front_set"
	peerlinkFrontListenEvent       = "peerlink_front_listen"

	peerlinkErrorLogMaxBytes = 256
	peerlinkErrorLogBurst    = 10
	peerlinkErrorLogWindow   = 10 * time.Second
)

var (
	peerlinkHeaderSecretRE = regexp.MustCompile(`(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-gray-peer-attach|x-gray-peer-attach-bridge)\s*[:=]\s*\S+(?:\s+\S+)?`)
	peerlinkTokenSecretRE  = regexp.MustCompile(`(?i)\b(bearer\s+\S+|sk-[a-z0-9_-]{8,}|eyJ[a-z0-9_-]{10,}\.[a-z0-9_-]{10,}(?:\.[a-z0-9_-]*)?)`)
)

func logTimestamp(now time.Time) string {
	return now.UTC().Format("2006-01-02T15:04:05.000Z")
}

// newPeerlinkSlog returns a JSON slog.Logger emitting ts, level, service, and event.
func newPeerlinkSlog(w io.Writer, now func() time.Time) *slog.Logger {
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
	return slog.New(handler).With(slog.String("service", peerlinkServiceName))
}

func sanitizePeerlinkError(raw string) string {
	cleaned := strings.Join(strings.Fields(raw), " ")
	if cleaned == "" {
		return ""
	}
	cleaned = peerlinkHeaderSecretRE.ReplaceAllString(cleaned, "$1=[redacted]")
	cleaned = peerlinkTokenSecretRE.ReplaceAllString(cleaned, "[redacted]")
	if len(cleaned) <= peerlinkErrorLogMaxBytes {
		return cleaned
	}
	const suffix = "...(truncated)"
	cut := peerlinkErrorLogMaxBytes - len(suffix)
	for cut > 0 && !utf8.RuneStart(cleaned[cut]) {
		cut--
	}
	return cleaned[:cut] + suffix
}

type peerlinkHTTPErrorWriter struct {
	mu         sync.Mutex
	slogger    *slog.Logger
	now        func() time.Time
	window     time.Duration
	burst      int
	windowAt   time.Time
	emitted    int
	suppressed uint64
}

func newPeerlinkHTTPServerErrorLog(w io.Writer, now func() time.Time) *log.Logger {
	clock := now
	if clock == nil {
		clock = time.Now
	}
	return log.New(&peerlinkHTTPErrorWriter{
		slogger: newPeerlinkSlog(w, clock),
		now:     clock,
		window:  peerlinkErrorLogWindow,
		burst:   peerlinkErrorLogBurst,
	}, "", 0)
}

func (w *peerlinkHTTPErrorWriter) Write(p []byte) (int, error) {
	msg := sanitizePeerlinkError(string(p))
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
	w.slogger.Log(context.Background(), level, peerlinkHTTPServerErrorEvent, attrs...)
	return len(p), nil
}
