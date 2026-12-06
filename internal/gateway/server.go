package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/sudogeeker/cfworker-online/internal/auth"
	"github.com/sudogeeker/cfworker-online/internal/config"
	"github.com/sudogeeker/cfworker-online/internal/egress"
	"github.com/sudogeeker/cfworker-online/internal/observability"
)

const studyLogMetaDefaultMaxBytes = 2 * 1024 * 1024 // 2 MiB per SPEC Section 5.2

// HealthChecker reports DoH subsystem health for /healthz.
type HealthChecker interface {
	Healthy() bool
}

// Server wires HTTP/1.1 + h2c endpoints, authentication, concurrency limits,
// structured access logging, and hot-reloadable policies.
type Server struct {
	cfg     atomic.Pointer[config.Config]
	auth    *auth.Authenticator
	fetcher *Fetcher
	binder  *egress.Binder
	health  HealthChecker
	logger  *slog.Logger
	metrics *observability.Metrics
	sem     chan struct{}
	handler http.Handler
}

// NewServer constructs the gateway HTTP handler and server wiring.
func NewServer(
	cfg *config.Config,
	authenticator *auth.Authenticator,
	fetcher *Fetcher,
	binder *egress.Binder,
	health HealthChecker,
	logger *slog.Logger,
	metrics *observability.Metrics,
) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		auth:    authenticator,
		fetcher: fetcher,
		binder:  binder,
		health:  health,
		logger:  logger,
		metrics: metrics,
		sem:     make(chan struct{}, cfg.Server.MaxConcurrency),
	}
	s.cfg.Store(cfg)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/v1/interfaces", s.handleInterfaces)
	mux.HandleFunc("/v1/fetch", s.handleV1Fetch)
	mux.HandleFunc("/fetch-pdf", s.handleStudyLogPDF)
	mux.HandleFunc("/fetch-meta", s.handleStudyLogMeta)
	mux.HandleFunc("/p/", s.handlePathProxy)

	if cfg.Observability.Metrics.Enabled && cfg.Observability.Metrics.Listen == "" && metrics != nil {
		mux.Handle(cfg.Observability.Metrics.Path, s.wrapMetrics(metrics))
	}

	// Accept both HTTP/1.1 and cleartext HTTP/2 (h2c) on loopback per SPEC Section 2.1.
	s.handler = h2c.NewHandler(mux, &http2.Server{})
	return s
}

// Handler returns the root HTTP/1.1 + h2c http.Handler (useful for httptest & http.Server).
func (s *Server) Handler() http.Handler {
	return s.handler
}

// ApplyReload updates live auth clients, security policies, and feature flags on SIGHUP.
func (s *Server) ApplyReload(newCfg *config.Config) {
	s.auth.Reload(newCfg)
	s.fetcher.UpdateSecurityConfig(newCfg.Security)
	s.cfg.Store(newCfg)
}

// HTTPServer returns a configured *http.Server bound to cfg.Server.Listen.
func (s *Server) HTTPServer() *http.Server {
	cfg := s.cfg.Load()
	return &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           s.handler,
		ReadTimeout:       cfg.Server.ReadTimeout.Duration,
		WriteTimeout:      cfg.Server.WriteTimeout.Duration,
		IdleTimeout:       cfg.Server.IdleTimeout.Duration,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    64 * 1024,
	}
}

func (s *Server) wrapMetrics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := s.cfg.Load()
		if cfg.Observability.Metrics.RequireAuth {
			if _, err := s.auth.Authenticate(r.Context(), r, nil, auth.AuthenticateOptions{
				SkipHMAC:      true,
				SkipRateLimit: true,
			}); err != nil {
				s.handleAuthError(w, "/metrics", err)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	cfg := s.cfg.Load()
	dohStatus := "healthy"
	if s.health != nil && !s.health.Healthy() {
		dohStatus = "degraded"
	}

	payload := map[string]any{
		"ok":     true,
		"egress": s.binder.Label(),
		"doh":    dohStatus,
	}
	if !cfg.Server.MinimalHealthz {
		if ip := s.binder.ActiveIP(); ip != "" {
			payload["egress_ip"] = ip
		}
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	s.metrics.RecordRequest("/healthz", http.StatusOK)
	if r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(payload)
	}
}

func (s *Server) handleInterfaces(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, s.metrics, http.StatusMethodNotAllowed, ErrCodeInvalidRequest, "method must be GET", 0)
		s.metrics.RecordRequest("/v1/interfaces", http.StatusMethodNotAllowed)
		return
	}
	cfg := s.cfg.Load()
	if _, err := s.auth.Authenticate(r.Context(), r, nil, auth.AuthenticateOptions{
		AllowStudyLogHeaders: cfg.Server.EnableStudyLogCompat,
		SkipHMAC:             r.Header.Get("X-CFWO-Signature") == "" && r.Header.Get("X-StudyLog-Signature") == "",
	}); err != nil {
		s.handleAuthError(w, "/v1/interfaces", err)
		return
	}

	ifaces, err := egress.ListInterfaces()
	if err != nil {
		writeJSONError(w, s.metrics, http.StatusInternalServerError, ErrCodeEgressBindFailed, err.Error(), 0)
		s.metrics.RecordRequest("/v1/interfaces", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	s.metrics.RecordRequest("/v1/interfaces", http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"active_egress": s.binder.Label(),
		"interfaces":    ifaces,
	})
}

type fetchJSONPayload struct {
	URL                string            `json:"url"`
	Method             string            `json:"method"`
	Headers            map[string]string `json:"headers"`
	Body               string            `json:"body"`
	FollowRedirects    *bool             `json:"follow_redirects"`
	MaxBytes           int64             `json:"max_bytes"`
	ExpectPDF          *bool             `json:"expect_pdf"`
	ExtractCitationPDF *bool             `json:"extract_citation_pdf"`
}

func (s *Server) handleV1Fetch(w http.ResponseWriter, r *http.Request) {
	s.handleJSONFetch(w, r, "/v1/fetch", false, false, 0)
}

func (s *Server) handleStudyLogPDF(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Load().Server.EnableStudyLogCompat {
		http.NotFound(w, r)
		return
	}
	s.handleJSONFetch(w, r, "/fetch-pdf", true, true, 0)
}

func (s *Server) handleStudyLogMeta(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Load().Server.EnableStudyLogCompat {
		http.NotFound(w, r)
		return
	}
	s.handleJSONFetch(w, r, "/fetch-meta", false, false, studyLogMetaDefaultMaxBytes)
}

func (s *Server) handleJSONFetch(w http.ResponseWriter, r *http.Request, endpoint string, defaultExpectPDF, defaultExtractPDF bool, defaultMaxBytes int64) {
	start := time.Now()
	cfg := s.cfg.Load()

	if r.Method != http.MethodPost {
		writeJSONError(w, s.metrics, http.StatusMethodNotAllowed, ErrCodeInvalidRequest, "method must be POST", 0)
		s.metrics.RecordRequest(endpoint, http.StatusMethodNotAllowed)
		return
	}

	rawBody, err := readBoundedRequestBody(r.Body, cfg.Server.MaxRequestBodyBytes)
	if err != nil {
		status := http.StatusBadRequest
		code := ErrCodeInvalidRequest
		if errors.Is(err, errRequestBodyTooLarge) {
			status = http.StatusRequestEntityTooLarge
			code = ErrCodeResponseTooLarge
		}
		writeJSONError(w, s.metrics, status, code, err.Error(), 0)
		s.metrics.RecordRequest(endpoint, status)
		return
	}

	client, err := s.auth.Authenticate(r.Context(), r, rawBody, auth.AuthenticateOptions{
		AllowStudyLogHeaders: cfg.Server.EnableStudyLogCompat,
	})
	if err != nil {
		s.handleAuthError(w, endpoint, err)
		return
	}

	var payload fetchJSONPayload
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		writeJSONError(w, s.metrics, http.StatusBadRequest, ErrCodeInvalidRequest, fmt.Sprintf("invalid JSON body: %v", err), 0)
		s.metrics.RecordRequest(endpoint, http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(payload.URL) == "" {
		writeJSONError(w, s.metrics, http.StatusBadRequest, ErrCodeInvalidRequest, "field \"url\" is required", 0)
		s.metrics.RecordRequest(endpoint, http.StatusBadRequest)
		return
	}

	followRedirects := true
	if payload.FollowRedirects != nil {
		followRedirects = *payload.FollowRedirects
	}
	expectPDF := defaultExpectPDF
	if payload.ExpectPDF != nil {
		expectPDF = *payload.ExpectPDF
	}
	extractPDF := defaultExtractPDF
	if payload.ExtractCitationPDF != nil {
		extractPDF = *payload.ExtractCitationPDF
	}
	maxBytes := payload.MaxBytes
	if maxBytes <= 0 && defaultMaxBytes > 0 {
		maxBytes = defaultMaxBytes
	}

	s.executeAndStream(w, r.Context(), endpoint, client, FetchRequest{
		URL:                payload.URL,
		Method:             payload.Method,
		Headers:            payload.Headers,
		Body:               []byte(payload.Body),
		FollowRedirects:    followRedirects,
		MaxBytes:           maxBytes,
		ExpectPDF:          expectPDF,
		ExtractCitationPDF: extractPDF,
	}, start)
}

func (s *Server) handlePathProxy(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	cfg := s.cfg.Load()
	if !cfg.Server.EnablePathProxy {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, s.metrics, http.StatusMethodNotAllowed, ErrCodeInvalidRequest, "path proxy only supports GET and HEAD", 0)
		s.metrics.RecordRequest("/p", http.StatusMethodNotAllowed)
		return
	}

	client, err := s.auth.Authenticate(r.Context(), r, nil, auth.AuthenticateOptions{
		AllowStudyLogHeaders: cfg.Server.EnableStudyLogCompat,
	})
	if err != nil {
		s.handleAuthError(w, "/p", err)
		return
	}

	trimmed := strings.TrimPrefix(r.URL.EscapedPath(), "/p/")
	if trimmed == "" {
		writeJSONError(w, s.metrics, http.StatusBadRequest, ErrCodeInvalidRequest, "path proxy URL must be /p/{host}/{path}", 0)
		s.metrics.RecordRequest("/p", http.StatusBadRequest)
		return
	}

	var hostPart, pathPart string
	if slash := strings.IndexByte(trimmed, '/'); slash >= 0 {
		hostPart = trimmed[:slash]
		pathPart = trimmed[slash:]
	} else {
		hostPart = trimmed
		pathPart = "/"
	}
	if unescapedHost, err := url.PathUnescape(hostPart); err == nil {
		hostPart = unescapedHost
	}

	targetURL := "https://" + hostPart + pathPart
	if r.URL.RawQuery != "" {
		targetURL += "?" + r.URL.RawQuery
	}

	fwdHeaders := make(map[string]string)
	for _, k := range []string{"Accept", "Accept-Language", "User-Agent", "Range", "If-None-Match", "If-Modified-Since"} {
		if v := r.Header.Get(k); v != "" {
			fwdHeaders[k] = v
		}
	}

	s.executeAndStream(w, r.Context(), "/p", client, FetchRequest{
		URL:             targetURL,
		Method:          r.Method,
		Headers:         fwdHeaders,
		FollowRedirects: true,
	}, start)
}

func (s *Server) executeAndStream(
	w http.ResponseWriter,
	ctx context.Context,
	endpoint string,
	client *auth.AuthenticatedClient,
	req FetchRequest,
	start time.Time,
) {
	// Acquire bounded concurrency slot.
	select {
	case s.sem <- struct{}{}:
		s.metrics.IncInflight()
		defer func() {
			<-s.sem
			s.metrics.DecInflight()
		}()
	default:
		writeJSONError(w, s.metrics, http.StatusTooManyRequests, ErrCodeConcurrencyLimit, "gateway concurrency limit reached", 1)
		s.metrics.RecordRequest(endpoint, http.StatusTooManyRequests)
		return
	}

	res, err := s.fetcher.Fetch(ctx, client.Policy, req)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) {
			writeJSONError(w, s.metrics, apiErr.Status, apiErr.Code, apiErr.Detail, apiErr.RetryAfter)
			s.metrics.RecordRequest(endpoint, apiErr.Status)
			s.logger.Warn("gateway request rejected",
				"endpoint", endpoint,
				"client", client.Name,
				"url", observability.ScrubURL(req.URL),
				"status", apiErr.Status,
				"code", apiErr.Code,
				"duration_ms", time.Since(start).Milliseconds(),
			)
			return
		}
		writeJSONError(w, s.metrics, http.StatusBadGateway, ErrCodeUpstreamHTTPError, err.Error(), 0)
		s.metrics.RecordRequest(endpoint, http.StatusBadGateway)
		return
	}
	defer func() { _ = res.Body.Close() }()

	if res.ContentType != "" {
		w.Header().Set("Content-Type", res.ContentType)
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-CFWO-Final-Host", res.FinalHost)
	w.Header().Set("X-CFWO-Egress-Interface", res.EgressInterface)
	w.Header().Set("X-CFWO-DNS-Source", res.DNSSource)
	w.WriteHeader(http.StatusOK)

	n, copyErr := io.Copy(w, res.Body)
	s.metrics.AddUpstreamBytes(n)
	s.metrics.RecordRequest(endpoint, http.StatusOK)

	s.logger.Info("gateway request completed",
		"endpoint", endpoint,
		"client", client.Name,
		"url", observability.ScrubURL(req.URL),
		"final_host", res.FinalHost,
		"egress", res.EgressInterface,
		"dns_source", res.DNSSource,
		"bytes", n,
		"stream_err", copyErr != nil,
		"duration_ms", time.Since(start).Milliseconds(),
	)
}

func (s *Server) handleAuthError(w http.ResponseWriter, endpoint string, err error) {
	var authErr *auth.AuthError
	if errors.As(err, &authErr) {
		writeJSONError(w, s.metrics, authErr.Status, string(authErr.Code), authErr.Detail, authErr.RetryAfter)
		s.metrics.RecordRequest(endpoint, authErr.Status)
		return
	}
	writeJSONError(w, s.metrics, http.StatusUnauthorized, ErrCodeInvalidToken, err.Error(), 0)
	s.metrics.RecordRequest(endpoint, http.StatusUnauthorized)
}

var errRequestBodyTooLarge = errors.New("request body exceeds maximum allowed size")

func readBoundedRequestBody(r io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = 64 * 1024
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read request body: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w (%d bytes)", errRequestBodyTooLarge, limit)
	}
	return data, nil
}
