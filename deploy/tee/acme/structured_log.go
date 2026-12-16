package main

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"
)

const (
	acmeServiceName = "gray-acme"

	acmeCAFailedEvent            = "acme_ca_failed"
	acmeCADetailEvent            = "acme_ca_detail"
	acmeCAAttemptEvent           = "acme_ca_attempt"
	acmeIssuedByEvent            = "acme_issued_by"
	acmeCertificateSHA256Event   = "acme_certificate_sha256"
	acmeAccountURIEvent          = "acme_account_uri"
	acmeChallengeDNS01Event      = "acme_challenge_dns01"
	acmeCertificateObtainedEvent = "acme_certificate_obtained"
	acmeSelfSignedEvent          = "acme_self_signed_certificate"
	acmeLegacyRemovedEvent       = "acme_legacy_removed"
	acmeErrorEvent               = "acme_error"
)

func acmeLogTimestamp(now time.Time) string {
	return now.UTC().Format("2006-01-02T15:04:05.000Z")
}

// newAcmeSlog returns a JSON slog.Logger preserving UTC RFC3339 millisecond timestamps
// with the canonical Gray TEE envelope (ts, level, service, event).
func newAcmeSlog(w io.Writer, now func() time.Time) *slog.Logger {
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
				return slog.String("ts", acmeLogTimestamp(clock()))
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
	return slog.New(handler).With(slog.String("service", acmeServiceName))
}

// newAcmeJSONLogf adapts gray-acme's logf seam to structured JSON via slog.NewJSONHandler,
// preserving timestamps, severity levels, service name, and typed attributes.
func newAcmeJSONLogf(w io.Writer, now func() time.Time) func(format string, args ...any) {
	logger := newAcmeSlog(w, now)
	return func(format string, args ...any) {
		raw := fmt.Sprintf(format, args...)
		body := strings.TrimPrefix(raw, "gray-acme: ")
		switch {
		case strings.HasPrefix(body, "ca="):
			rest := strings.TrimPrefix(body, "ca=")
			caHost, after, hasSpace := strings.Cut(rest, " ")
			switch {
			case hasSpace && strings.HasPrefix(after, "failed: "):
				reason := strings.TrimPrefix(after, "failed: ")
				logger.Error(acmeCAFailedEvent, slog.String("ca", caHost), slog.String("error", reason), slog.String("message", body))
			case hasSpace && strings.HasPrefix(after, "detail: "):
				detail := strings.TrimPrefix(after, "detail: ")
				logger.Warn(acmeCADetailEvent, slog.String("ca", caHost), slog.String("detail", detail), slog.String("message", body))
			default:
				logger.Info(acmeCAAttemptEvent, slog.String("ca", caHost), slog.String("message", body))
			}
		case strings.HasPrefix(body, "issued_by="):
			logger.Info(acmeIssuedByEvent, slog.String("issued_by", strings.TrimPrefix(body, "issued_by=")), slog.String("message", body))
		case strings.HasPrefix(body, "certificate_sha256="):
			logger.Info(acmeCertificateSHA256Event, slog.String("certificate_sha256", strings.TrimPrefix(body, "certificate_sha256=")), slog.String("message", body))
		case strings.HasPrefix(body, "account_uri="):
			logger.Info(acmeAccountURIEvent, slog.String("account_uri", strings.TrimPrefix(body, "account_uri=")), slog.String("message", body))
		case strings.HasPrefix(body, "challenge=dns-01 "):
			logger.Info(acmeChallengeDNS01Event, slog.String("challenge", "dns-01"), slog.String("message", body))
		case strings.HasPrefix(body, "obtained certificate "):
			logger.Info(acmeCertificateObtainedEvent, slog.String("message", body))
		case strings.HasPrefix(body, "made a self-signed certificate "):
			logger.Info(acmeSelfSignedEvent, slog.String("message", body))
		case strings.HasPrefix(body, "removed the pre-D133 "):
			logger.Info(acmeLegacyRemovedEvent, slog.String("message", body))
		default:
			logger.Error(acmeErrorEvent, slog.String("error", body), slog.String("message", body))
		}
	}
}
