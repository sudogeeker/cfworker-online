package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testValidToken = "0123456789abcdef0123456789abcdef"

func TestParseConfigExample(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatalf("read config.example.yaml: %v", err)
	}

	env := map[string]string{
		"CFWO_BEARER_TOKEN": testValidToken,
		"CFWO_HMAC_SECRET":  "super-secret-hmac-key-for-unit-test",
	}
	cfg, err := ParseWithEnv(data, func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err != nil {
		t.Fatalf("ParseWithEnv(config.example.yaml) failed: %v", err)
	}

	if cfg.Server.Listen != "127.0.0.1:8788" {
		t.Fatalf("unexpected listen addr: %s", cfg.Server.Listen)
	}
	if len(cfg.Auth.Clients) != 1 || cfg.Auth.Clients[0].Name != "studylog-worker" {
		t.Fatalf("unexpected clients: %+v", cfg.Auth.Clients)
	}
	if cfg.Auth.Clients[0].BearerToken != testValidToken {
		t.Fatalf("env substitution failed for bearer_token")
	}
	if len(cfg.DNS.DoHUpstreams) != 3 {
		t.Fatalf("expected 3 DoH upstreams, got %d", len(cfg.DNS.DoHUpstreams))
	}
	if len(cfg.Security.PathPinnedHosts) != 1 || cfg.Security.PathPinnedHosts[0].Host != "raw.githubusercontent.com" {
		t.Fatalf("unexpected path_pinned_hosts: %+v", cfg.Security.PathPinnedHosts)
	}
}

func TestConfigValidationRejectsInsecureDefaults(t *testing.T) {
	baseYAML := `
server:
  listen: "127.0.0.1:8788"
auth:
  clients:
    - name: "w1"
      bearer_token: "0123456789abcdef0123456789abcdef"
egress:
  interface: "eth0"
  strict_bind: true
dns:
  doh_upstreams:
    - name: "cf"
      url: "https://cloudflare-dns.com/dns-query"
      bootstrap_ips: ["1.1.1.1"]
security:
  allowed_hosts: ["arxiv.org"]
`

	cases := []struct {
		name    string
		patch   func(string) string
		wantErr string
	}{
		{
			name:    "non-loopback server rejected by default",
			patch:   func(s string) string { return strings.Replace(s, "127.0.0.1:8788", "0.0.0.0:8788", 1) },
			wantErr: "must bind to loopback",
		},
		{
			name:    "short bearer token rejected",
			patch:   func(s string) string { return strings.Replace(s, testValidToken, "short", 1) },
			wantErr: "at least 32 characters",
		},
		{
			name:    "disable block_private_ips rejected",
			patch:   func(s string) string { return s + "\n  block_private_ips: false\n" },
			wantErr: "block_private_ips cannot be disabled",
		},
		{
			name:    "disable require_https rejected",
			patch:   func(s string) string { return s + "\n  require_https: false\n" },
			wantErr: "require_https cannot be disabled",
		},
		{
			name:    "unknown field rejected",
			patch:   func(s string) string { return s + "\nunknown_top_field: true\n" },
			wantErr: "not found",
		},
		{
			name: "non-loopback local stub rejected by default",
			patch: func(s string) string {
				return strings.Replace(s, "doh_upstreams:", "local_stub:\n    enabled: true\n    listen_udp: \"0.0.0.0:5353\"\n  doh_upstreams:", 1)
			},
			wantErr: "must bind to loopback",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.patch(baseYAML)))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}
}

func TestExpandEnvDefaultSyntax(t *testing.T) {
	in := []byte(`token: "${MY_TOK:-fallback-value}"`)
	out, missing := ExpandEnv(in, func(string) (string, bool) { return "", false })
	if string(out) != `token: "fallback-value"` {
		t.Fatalf("unexpected expanded output: %s", out)
	}
	if len(missing) != 0 {
		t.Fatalf("expected no missing vars when default provided, got %v", missing)
	}
}

func TestManagerReloadKeepsOldOnError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	valid := `
server:
  listen: "127.0.0.1:8788"
auth:
  clients:
    - name: "c1"
      bearer_token: "0123456789abcdef0123456789abcdef"
egress:
  strict_bind: false
dns:
  doh_upstreams:
    - name: "cf"
      url: "https://cloudflare-dns.com/dns-query"
      bootstrap_ips: ["1.1.1.1"]
security:
  allowed_hosts: ["arxiv.org"]
`
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(path, cfg)

	// Write broken YAML and ensure reload fails while preserving old config.
	if err := os.WriteFile(path, []byte("server:\n  listen: \"0.0.0.0:8788\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Reload(); err == nil {
		t.Fatal("expected reload to fail on invalid config")
	}
	if mgr.Current().Security.AllowedHosts[0] != "arxiv.org" {
		t.Fatal("previous config was not preserved after failed reload")
	}

	// Write updated valid YAML and verify reload succeeds.
	updated := strings.Replace(valid, "arxiv.org", "ieeexplore.ieee.org", 1)
	if err := os.WriteFile(path, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded, err := mgr.Reload()
	if err != nil {
		t.Fatalf("expected reload to succeed: %v", err)
	}
	if reloaded.Security.AllowedHosts[0] != "ieeexplore.ieee.org" {
		t.Fatalf("unexpected reloaded host: %v", reloaded.Security.AllowedHosts)
	}
}
