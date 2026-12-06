package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIVersionAndIfaces(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"version"}, &out, &errBuf); code != 0 {
		t.Fatalf("version exited %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "cfworker-online") {
		t.Fatalf("unexpected version output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"ifaces", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("ifaces --json exited %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"name"`) {
		t.Fatalf("unexpected ifaces JSON output: %s", out.String())
	}
}

func TestCLIHealthcheckAndCheckSkipNetwork(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"healthcheck", "--url", srv.URL + "/healthz"}, &out, &errBuf); code != 0 {
		t.Fatalf("healthcheck failed (%d): %s", code, errBuf.String())
	}

	// Test `check --skip-network` with valid temporary config.
	cfgFile := filepath.Join(t.TempDir(), "config.yaml")
	yamlContent := `
server:
  listen: "127.0.0.1:8788"
auth:
  clients:
    - name: "test-worker"
      bearer_token: "0123456789abcdef0123456789abcdef"
egress:
  strict_bind: false
dns:
  doh_upstreams:
    - name: "cloudflare"
      url: "https://cloudflare-dns.com/dns-query"
      bootstrap_ips: ["1.1.1.1"]
security:
  allowed_hosts: ["arxiv.org"]
`
	if err := os.WriteFile(cfgFile, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"check", "-c", cfgFile, "--skip-network"}, &out, &errBuf); code != 0 {
		t.Fatalf("check --skip-network failed (%d): stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "[ OK ] config schema valid") {
		t.Fatalf("unexpected check output: %s", out.String())
	}
}
