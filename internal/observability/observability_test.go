package observability

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestScrubURL(t *testing.T) {
	got := ScrubURL("https://user:pass@api.example.org/search?q=transformers&api_key=supersecret&token=abc&page=2")
	if strings.Contains(got, "user:pass") {
		t.Fatalf("userinfo was not scrubbed: %s", got)
	}
	if strings.Contains(got, "supersecret") || strings.Contains(got, "token=abc") {
		t.Fatalf("sensitive query params were not scrubbed: %s", got)
	}
	if !strings.Contains(got, "q=transformers") || !strings.Contains(got, "page=2") {
		t.Fatalf("non-sensitive query params were lost: %s", got)
	}
}

func TestScrubHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("Authorization", "Bearer topsecret")
	h.Set("X-CFWO-Signature", "deadbeef")
	h.Set("Accept", "application/pdf")

	out := ScrubHeaders(h)
	if out["Authorization"] != "REDACTED" || out["X-Cfwo-Signature"] != "REDACTED" {
		t.Fatalf("expected sensitive headers redacted: %+v", out)
	}
	if out["Accept"] != "application/pdf" {
		t.Fatalf("expected Accept preserved: %+v", out)
	}
}

func TestLoggerAndMetrics(t *testing.T) {
	var buf bytes.Buffer
	logger, lvl, err := NewLogger("info", "json", &buf)
	if err != nil {
		t.Fatal(err)
	}
	logger.Debug("hidden")
	logger.Info("visible")
	if strings.Contains(buf.String(), "hidden") || !strings.Contains(buf.String(), "visible") {
		t.Fatalf("unexpected log output: %s", buf.String())
	}
	lvl.Set(-4) // debug
	logger.Debug("now-visible")
	if !strings.Contains(buf.String(), "now-visible") {
		t.Fatalf("dynamic LevelVar did not take effect: %s", buf.String())
	}

	m := NewMetrics()
	m.IncInflight()
	m.RecordRequest("/v1/fetch", 200)
	m.RecordError("ssrf_blocked_ip")
	m.RecordDNSQuery("doh:cloudflare", "ok")
	m.AddUpstreamBytes(1024)
	m.SetDNSCacheEntries(42)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	m.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`cfwo_inflight_requests 1`,
		`cfwo_upstream_bytes_total 1024`,
		`cfwo_dns_cache_entries 42`,
		`cfwo_requests_total{endpoint="/v1/fetch",status="200"} 1`,
		`cfwo_errors_total{code="ssrf_blocked_ip"} 1`,
		`cfwo_dns_queries_total{source="doh:cloudflare",status="ok"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q:\n%s", want, body)
		}
	}
}
