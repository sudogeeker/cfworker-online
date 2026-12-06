package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sudogeeker/cfworker-online/internal/auth"
	"github.com/sudogeeker/cfworker-online/internal/config"
	"github.com/sudogeeker/cfworker-online/internal/dns"
	"github.com/sudogeeker/cfworker-online/internal/egress"
	"github.com/sudogeeker/cfworker-online/internal/observability"
	"github.com/sudogeeker/cfworker-online/internal/security"
)

type staticResolver struct {
	records map[string][]netip.Addr
	healthy bool
}

func (r *staticResolver) LookupIP(_ context.Context, host, _ string) (*dns.ResolveResult, error) {
	addrs, ok := r.records[host]
	if !ok {
		return nil, dns.ErrDoHFailed
	}
	return &dns.ResolveResult{
		Addrs:  addrs,
		Source: "doh:mock",
	}, nil
}

func (r *staticResolver) Healthy() bool { return r.healthy }

const (
	gwTestToken  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	gwTestSecret = "gateway-hmac-secret-test-987654321"
)

func setupTestGateway(t *testing.T, upstream *httptest.Server, resolver *staticResolver, bypassLoopbackSSRF bool) (*Server, string) {
	t.Helper()
	_, portStr, err := net.SplitHostPort(upstream.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portStr)

	cfg := config.DefaultConfig()
	cfg.Server.EnablePathProxy = true
	cfg.Server.EnableStudyLogCompat = true
	cfg.Server.MinimalHealthz = true
	cfg.Server.MaxConcurrency = 2
	cfg.Egress.StrictBind = false
	cfg.Auth.Clients = []config.ClientConfig{
		{
			Name:            "studylog",
			BearerToken:     gwTestToken,
			HMACSecret:      gwTestSecret,
			HMACSkewSeconds: 60,
			RateLimitRPM:    600,
		},
	}
	cfg.Security.AllowedPorts = []int{443, port}
	cfg.Security.AllowedHosts = []string{"example.com", "redirect.example.com", "ssrf.example.com"}
	cfg.Security.MaxRedirects = 3
	cfg.Security.MaxResponseBytes = 1024 * 1024

	binder, err := egress.NewBinder(egress.BinderConfig{IPFamily: "ipv4", StrictBind: false}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	metrics := observability.NewMetrics()
	authenticator := auth.NewAuthenticator(&cfg, nil)

	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())

	opts := []FetcherOption{
		WithTLSConfigMutator(func(tc *tls.Config) {
			tc.RootCAs = roots
		}),
	}
	if bypassLoopbackSSRF {
		// Allow dialing httptest's 127.0.0.1 while STILL blocking 169.254.169.254 / 10.0.0.1!
		opts = append(opts, WithIPValidator(func(addrs []netip.Addr) error {
			for _, a := range addrs {
				if a == netip.MustParseAddr("127.0.0.1") {
					continue
				}
				if security.IsDeniedIP(a) {
					return security.ErrSSRFBlockedIP
				}
			}
			return nil
		}))
	}

	fetcher := NewFetcher(&cfg, resolver, binder, nil, metrics, opts...)
	srv := NewServer(&cfg, authenticator, fetcher, binder, resolver, nil, metrics)
	return srv, portStr
}

func signRequest(req *http.Request, body []byte, studyLog bool, offsetSec int64) {
	ts := time.Now().Unix() + offsetSec
	sig := hex.EncodeToString(auth.ComputeHMAC([]byte(gwTestSecret), ts, body))
	req.Header.Set("Authorization", "Bearer "+gwTestToken)
	if studyLog {
		req.Header.Set("X-StudyLog-Timestamp", strconv.FormatInt(ts, 10))
		req.Header.Set("X-StudyLog-Signature", sig)
	} else {
		req.Header.Set("X-CFWO-Timestamp", strconv.FormatInt(ts, 10))
		req.Header.Set("X-CFWO-Signature", sig)
	}
}

func TestGatewayEndToEndFetchPDFAndCitationExtraction(t *testing.T) {
	var seenAuthOnTarget string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/landing":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<html><head><meta name="citation_pdf_url" content="/paper.pdf"></head><body>Abstract</body></html>`)
		case "/paper.pdf":
			w.Header().Set("Content-Type", "application/pdf")
			_, _ = w.Write([]byte("%PDF-1.7\nhello scholarly world"))
		case "/not-pdf":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "this is plain text not a pdf")
		case "/redirect-to-paper":
			w.Header().Set("Location", "/paper.pdf")
			w.WriteHeader(http.StatusFound)
		case "/redirect-loop":
			w.Header().Set("Location", "/redirect-loop")
			w.WriteHeader(http.StatusFound)
		case "/redirect-ssrf":
			w.Header().Set("Location", "https://ssrf.example.com:"+strings.Split(r.Host, ":")[1]+"/secret")
			w.WriteHeader(http.StatusFound)
		case "/redirect-cross-host":
			w.Header().Set("Location", "https://redirect.example.com:"+strings.Split(r.Host, ":")[1]+"/check-auth")
			w.WriteHeader(http.StatusFound)
		case "/check-auth":
			seenAuthOnTarget = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
		case "/large":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(bytes.Repeat([]byte("A"), 4096))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	resolver := &staticResolver{
		healthy: true,
		records: map[string][]netip.Addr{
			"example.com":          {netip.MustParseAddr("127.0.0.1")},
			"redirect.example.com": {netip.MustParseAddr("127.0.0.1")},
			"ssrf.example.com":     {netip.MustParseAddr("169.254.169.254")},
		},
	}

	srv, portStr := setupTestGateway(t, upstream, resolver, true)
	base := "https://example.com:" + portStr

	// 1. /healthz minimal mode hides IPs.
	{
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("/healthz status = %d", rec.Code)
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if out["ok"] != true || out["doh"] != "healthy" {
			t.Fatalf("unexpected /healthz body: %+v", out)
		}
		if _, hasIP := out["egress_ip"]; hasIP {
			t.Fatalf("minimal_healthz should omit egress_ip: %+v", out)
		}
	}

	// 2. StudyLog /fetch-pdf extracts <meta name="citation_pdf_url"> from landing HTML and returns verified PDF!
	{
		body, _ := json.Marshal(map[string]any{"url": base + "/landing"})
		req := httptest.NewRequest(http.MethodPost, "/fetch-pdf", bytes.NewReader(body))
		signRequest(req, body, true, 0)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("/fetch-pdf failed: %d %s", rec.Code, rec.Body.String())
		}
		if !bytes.HasPrefix(rec.Body.Bytes(), []byte("%PDF-1.7")) {
			t.Fatalf("unexpected PDF payload: %q", rec.Body.String())
		}
		if rec.Header().Get("X-CFWO-Final-Host") != "example.com" || rec.Header().Get("X-CFWO-DNS-Source") != "doh:mock" {
			t.Fatalf("missing diagnostic headers: %+v", rec.Header())
		}
		if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing security headers: %+v", rec.Header())
		}
	}

	// 3. Non-PDF returned to /fetch-pdf -> 502 upstream_not_pdf.
	{
		body, _ := json.Marshal(map[string]any{"url": base + "/not-pdf"})
		req := httptest.NewRequest(http.MethodPost, "/fetch-pdf", bytes.NewReader(body))
		signRequest(req, body, false, 1)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assertJSONError(t, rec, http.StatusBadGateway, ErrCodeUpstreamNotPDF)
	}

	// 4. Redirect to SSRF IP (169.254.169.254) -> 403 ssrf_blocked_ip!
	{
		body, _ := json.Marshal(map[string]any{"url": base + "/redirect-ssrf"})
		req := httptest.NewRequest(http.MethodPost, "/v1/fetch", bytes.NewReader(body))
		signRequest(req, body, false, 2)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assertJSONError(t, rec, http.StatusForbidden, ErrCodeSSRFBlockedIP)
	}

	// 5. Redirect loop -> 502 too_many_redirects.
	{
		body, _ := json.Marshal(map[string]any{"url": base + "/redirect-loop"})
		req := httptest.NewRequest(http.MethodPost, "/v1/fetch", bytes.NewReader(body))
		signRequest(req, body, false, 3)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assertJSONError(t, rec, http.StatusBadGateway, ErrCodeTooManyRedirects)
	}

	// 6. Cross-host redirect strips Authorization header!
	{
		body, _ := json.Marshal(map[string]any{
			"url":     base + "/redirect-cross-host",
			"headers": map[string]string{"Authorization": "Bearer secret-upstream-cred"},
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/fetch", bytes.NewReader(body))
		signRequest(req, body, false, 4)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("cross-host redirect failed: %d %s", rec.Code, rec.Body.String())
		}
		if seenAuthOnTarget != "" {
			t.Fatalf("expected Authorization header stripped on cross-host redirect, saw %q", seenAuthOnTarget)
		}
	}

	// 7. Response size cap -> 413 response_too_large.
	{
		body, _ := json.Marshal(map[string]any{
			"url":       base + "/large",
			"max_bytes": 1024,
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/fetch", bytes.NewReader(body))
		signRequest(req, body, false, 5)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assertJSONError(t, rec, http.StatusRequestEntityTooLarge, ErrCodeResponseTooLarge)
	}

	// 8. Path reverse-proxy GET /p/{host}/{path} works through exact same pipeline.
	{
		req := httptest.NewRequest(http.MethodGet, "/p/example.com:"+portStr+"/paper.pdf", nil)
		signRequest(req, nil, false, 6)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("/p/ proxy failed: %d %s", rec.Code, rec.Body.String())
		}
		if !bytes.HasPrefix(rec.Body.Bytes(), []byte("%PDF-1.7")) {
			t.Fatalf("unexpected /p/ body: %q", rec.Body.String())
		}
	}

	// 9. Authenticated /v1/interfaces returns host NIC list.
	{
		req := httptest.NewRequest(http.MethodGet, "/v1/interfaces", nil)
		req.Header.Set("Authorization", "Bearer "+gwTestToken)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("/v1/interfaces failed: %d %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `"interfaces"`) {
			t.Fatalf("unexpected /v1/interfaces response: %s", rec.Body.String())
		}
	}
}

func TestProductionDefaultSSRFBlocksLoopback(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "should never be reached")
	}))
	defer upstream.Close()

	resolver := &staticResolver{
		healthy: true,
		records: map[string][]netip.Addr{
			"example.com": {netip.MustParseAddr("127.0.0.1")},
		},
	}

	// bypassLoopbackSSRF = false -> default production security.ValidatePublicIPs!
	srv, portStr := setupTestGateway(t, upstream, resolver, false)
	body, _ := json.Marshal(map[string]any{"url": "https://example.com:" + portStr + "/"})
	req := httptest.NewRequest(http.MethodPost, "/v1/fetch", bytes.NewReader(body))
	signRequest(req, body, false, 10)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	assertJSONError(t, rec, http.StatusForbidden, ErrCodeSSRFBlockedIP)
}

func assertJSONError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("expected HTTP %d, got %d (body: %s)", wantStatus, rec.Code, rec.Body.String())
	}
	var p errorPayload
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatalf("response is not JSON error payload: %v (%s)", err, rec.Body.String())
	}
	if p.Error != wantCode {
		t.Fatalf("expected error code %q, got %q (detail: %s)", wantCode, p.Error, p.Detail)
	}
}
