package observability

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
)

var sensitiveQueryKeys = map[string]struct{}{
	"token":         {},
	"access_token":  {},
	"auth":          {},
	"key":           {},
	"api_key":       {},
	"apikey":        {},
	"secret":        {},
	"client_secret": {},
	"sig":           {},
	"signature":     {},
	"password":      {},
	"passwd":        {},
	"pwd":           {},
	"jwt":           {},
	"session":       {},
	"credential":    {},
	"credentials":   {},
}

var sensitiveHeaders = map[string]struct{}{
	"authorization":           {},
	"proxy-authorization":     {},
	"cookie":                  {},
	"set-cookie":              {},
	"cf-access-jwt-assertion": {},
	"cf-access-client-secret": {},
	"x-cfwo-signature":        {},
	"x-studylog-signature":    {},
	"x-api-key":               {},
}

// ParseLevel converts a string log level into a slog.Level.
func ParseLevel(level string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info", "":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid log level %q (expected debug, info, warn, or error)", level)
	}
}

// NewLogger initializes a structured slog.Logger with a dynamic LevelVar so
// hot-reloads can change log verbosity safely without swapping loggers.
func NewLogger(level, format string, w io.Writer) (*slog.Logger, *slog.LevelVar, error) {
	lvl, err := ParseLevel(level)
	if err != nil {
		return nil, nil, err
	}
	levelVar := new(slog.LevelVar)
	levelVar.Set(lvl)

	opts := &slog.HandlerOptions{
		Level: levelVar,
	}

	var handler slog.Handler
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json", "":
		handler = slog.NewJSONHandler(w, opts)
	case "text":
		handler = slog.NewTextHandler(w, opts)
	default:
		return nil, nil, fmt.Errorf("invalid log format %q (expected json or text)", format)
	}
	return slog.New(handler), levelVar, nil
}

// ScrubURL removes embedded credentials and redacts sensitive query parameter
// values before writing URLs to access logs.
func ScrubURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "<invalid-url>"
	}
	u.User = nil
	if u.RawQuery != "" {
		q := u.Query()
		changed := false
		for k := range q {
			lower := strings.ToLower(k)
			if _, ok := sensitiveQueryKeys[lower]; ok || strings.Contains(lower, "token") || strings.Contains(lower, "secret") || strings.Contains(lower, "key") {
				q.Set(k, "REDACTED")
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}
	return u.String()
}

// ScrubHeaders returns a log-safe snapshot of HTTP headers with authentication
// and signature headers redacted.
func ScrubHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vals := range h {
		if _, secret := sensitiveHeaders[strings.ToLower(k)]; secret {
			out[k] = "REDACTED"
			continue
		}
		out[k] = strings.Join(vals, ", ")
	}
	return out
}
