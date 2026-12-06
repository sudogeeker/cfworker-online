package gateway

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/sudogeeker/cfworker-online/internal/observability"
)

// Standardized SPEC Section 5.1 error codes.
const (
	ErrCodeInvalidRequest     = "invalid_request"
	ErrCodeInvalidToken       = "invalid_token"
	ErrCodeMissingHMAC        = "missing_hmac"
	ErrCodeTimestampExpired   = "timestamp_expired"
	ErrCodeInvalidHMAC        = "invalid_hmac"
	ErrCodeReplayDetected     = "replay_detected"
	ErrCodeInvalidCFAccessJWT = "invalid_cf_access_jwt"
	ErrCodeHTTPSRequired      = "https_required"
	ErrCodeHostNotAllowed     = "host_not_allowed"
	ErrCodePathNotAllowed     = "path_not_allowed"
	ErrCodeSSRFBlockedIP      = "ssrf_blocked_ip"
	ErrCodeResponseTooLarge   = "response_too_large"
	ErrCodeConcurrencyLimit   = "concurrency_limit_reached"
	ErrCodeRateLimitExceeded  = "rate_limit_exceeded"
	ErrCodeDNSDoHFailed       = "dns_doh_failed"
	ErrCodeUpstreamHTTPError  = "upstream_http_error"
	ErrCodeUpstreamNotPDF     = "upstream_not_pdf"
	ErrCodeTooManyRedirects   = "too_many_redirects"
	ErrCodeEgressBindFailed   = "egress_bind_failed"
)

// APIError is a structured gateway error mapping cleanly to HTTP status & JSON payload.
type APIError struct {
	Status     int
	Code       string
	Detail     string
	RetryAfter int
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Detail)
}

type errorPayload struct {
	Error  string `json:"error"`
	Detail string `json:"detail"`
}

func writeJSONError(w http.ResponseWriter, metrics *observability.Metrics, status int, code, detail string, retryAfter int) {
	metrics.RecordError(code)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if retryAfter > 0 {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorPayload{
		Error:  code,
		Detail: detail,
	})
}
