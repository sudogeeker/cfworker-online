package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration wraps time.Duration for clean YAML string unmarshaling (e.g. "15s").
type Duration struct {
	time.Duration
}

// UnmarshalYAML parses a YAML scalar duration string.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return fmt.Errorf("invalid duration value: %w", err)
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		d.Duration = 0
		return nil
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	d.Duration = parsed
	return nil
}

// MarshalYAML encodes the duration as a Go duration string.
func (d Duration) MarshalYAML() (any, error) {
	return d.Duration.String(), nil
}

// Config is the top-level declarative configuration for cfworker-online.
type Config struct {
	Server        ServerConfig        `yaml:"server"`
	Auth          AuthConfig          `yaml:"auth"`
	Egress        EgressConfig        `yaml:"egress"`
	DNS           DNSConfig           `yaml:"dns"`
	Security      SecurityConfig      `yaml:"security"`
	Observability ObservabilityConfig `yaml:"observability"`
}

// ServerConfig controls the loopback HTTP/1.1 + h2c gateway listener.
type ServerConfig struct {
	Listen               string   `yaml:"listen"`
	AllowNonLoopback     bool     `yaml:"allow_non_loopback"`
	ReadTimeout          Duration `yaml:"read_timeout"`
	WriteTimeout         Duration `yaml:"write_timeout"`
	IdleTimeout          Duration `yaml:"idle_timeout"`
	MaxConcurrency       int      `yaml:"max_concurrency"`
	MaxRequestBodyBytes  int64    `yaml:"max_request_body_bytes"`
	EnablePathProxy      bool     `yaml:"enable_path_proxy"`
	EnableStudyLogCompat bool     `yaml:"enable_studylog_compat"`
	MinimalHealthz       bool     `yaml:"minimal_healthz"`
	LogLevel             string   `yaml:"log_level"`
	LogFormat            string   `yaml:"log_format"`
}

// AuthConfig configures Cloudflare Access JWT verification and named clients.
type AuthConfig struct {
	CloudflareAccess CloudflareAccessConfig `yaml:"cloudflare_access"`
	Clients          []ClientConfig         `yaml:"clients"`
}

// CloudflareAccessConfig enables local verification of Cf-Access-Jwt-Assertion.
type CloudflareAccessConfig struct {
	Enabled             bool     `yaml:"enabled"`
	TeamDomain          string   `yaml:"team_domain"`
	AudienceTag         string   `yaml:"audience_tag"`
	JWKSRefreshInterval Duration `yaml:"jwks_refresh_interval"`
}

// ClientConfig defines a named Worker client identity and optional scoped policy.
type ClientConfig struct {
	Name            string           `yaml:"name"`
	BearerToken     string           `yaml:"bearer_token"`
	HMACSecret      string           `yaml:"hmac_secret"`
	HMACSkewSeconds int              `yaml:"hmac_skew_seconds"`
	RateLimitRPM    int              `yaml:"rate_limit_rpm"`
	AllowedHosts    []string         `yaml:"allowed_hosts"`
	PathPinnedHosts []PathPinnedHost `yaml:"path_pinned_hosts"`
}

// EgressConfig configures outbound NIC binding, IP family, and upstream timeouts.
type EgressConfig struct {
	Interface             string   `yaml:"interface"`
	SourceIP              string   `yaml:"source_ip"`
	IPFamily              string   `yaml:"ip_family"`
	StrictBind            bool     `yaml:"strict_bind"`
	DHCPRefreshInterval   Duration `yaml:"dhcp_refresh_interval"`
	ConnectTimeout        Duration `yaml:"connect_timeout"`
	TLSHandshakeTimeout   Duration `yaml:"tls_handshake_timeout"`
	ResponseHeaderTimeout Duration `yaml:"response_header_timeout"`
	RequestTimeout        Duration `yaml:"request_timeout"`
	UserAgent             string   `yaml:"user_agent"`
	UpstreamProxy         string   `yaml:"upstream_proxy"`
}

// DNSConfig controls internal RFC 8484 DoH resolution, split rules, and local stub.
type DNSConfig struct {
	Mode            string              `yaml:"mode"`
	Strategy        string              `yaml:"strategy"`
	FailClosed      bool                `yaml:"fail_closed"`
	EgressInterface string              `yaml:"egress_interface"`
	Cache           DNSCacheConfig      `yaml:"cache"`
	DoHUpstreams    []DoHUpstreamConfig `yaml:"doh_upstreams"`
	LocalStub       LocalStubConfig     `yaml:"local_stub"`
	SplitRules      []SplitRuleConfig   `yaml:"split_rules"`
}

// DNSCacheConfig defines bounded LRU TTL caching parameters.
type DNSCacheConfig struct {
	MinTTL     Duration `yaml:"min_ttl"`
	MaxTTL     Duration `yaml:"max_ttl"`
	MaxEntries int      `yaml:"max_entries"`
}

// DoHUpstreamConfig defines a single bootstrap-pinned RFC 8484 DoH upstream.
type DoHUpstreamConfig struct {
	Name         string   `yaml:"name"`
	URL          string   `yaml:"url"`
	BootstrapIPs []string `yaml:"bootstrap_ips"`
	Timeout      Duration `yaml:"timeout"`
}

// LocalStubConfig configures the optional local 127.0.0.1 DNS-to-DoH forwarder.
type LocalStubConfig struct {
	Enabled          bool   `yaml:"enabled"`
	ListenUDP        string `yaml:"listen_udp"`
	ListenTCP        string `yaml:"listen_tcp"`
	AllowNonLoopback bool   `yaml:"allow_non_loopback"`
}

// SplitRuleConfig routes explicit internal suffixes to a local nameserver.
type SplitRuleConfig struct {
	Suffix     string   `yaml:"suffix"`
	Nameserver string   `yaml:"nameserver"`
	Timeout    Duration `yaml:"timeout"`
}

// SecurityConfig defines allowlist, path-pinning, SSRF, and response guardrails.
type SecurityConfig struct {
	Mode             string           `yaml:"mode"`
	RequireHTTPS     bool             `yaml:"require_https"`
	AllowedPorts     []int            `yaml:"allowed_ports"`
	BlockPrivateIPs  bool             `yaml:"block_private_ips"`
	MaxRedirects     int              `yaml:"max_redirects"`
	MaxResponseBytes int64            `yaml:"max_response_bytes"`
	AllowedHosts     []string         `yaml:"allowed_hosts"`
	PathPinnedHosts  []PathPinnedHost `yaml:"path_pinned_hosts"`
}

// PathPinnedHost constrains a host to explicit URL path prefixes (or glob prefixes).
type PathPinnedHost struct {
	Host         string   `yaml:"host"`
	PathPrefixes []string `yaml:"path_prefixes"`
}

// ObservabilityConfig controls optional Prometheus metrics exposure.
type ObservabilityConfig struct {
	Metrics MetricsConfig `yaml:"metrics"`
}

// MetricsConfig controls the optional Prometheus /metrics endpoint.
type MetricsConfig struct {
	Enabled     bool   `yaml:"enabled"`
	Path        string `yaml:"path"`
	Listen      string `yaml:"listen"`
	RequireAuth bool   `yaml:"require_auth"`
}

// DefaultConfig returns a Config pre-populated with safe defaults matching SPEC.md.
func DefaultConfig() Config {
	return Config{
		Server: ServerConfig{
			Listen:               "127.0.0.1:8788",
			AllowNonLoopback:     false,
			ReadTimeout:          Duration{15 * time.Second},
			WriteTimeout:         Duration{60 * time.Second},
			IdleTimeout:          Duration{60 * time.Second},
			MaxConcurrency:       12,
			MaxRequestBodyBytes:  64 * 1024, // 64 KiB
			EnablePathProxy:      false,
			EnableStudyLogCompat: true,
			MinimalHealthz:       true,
			LogLevel:             "info",
			LogFormat:            "json",
		},
		Auth: AuthConfig{
			CloudflareAccess: CloudflareAccessConfig{
				Enabled:             false,
				JWKSRefreshInterval: Duration{15 * time.Minute},
			},
		},
		Egress: EgressConfig{
			IPFamily:              "ipv4",
			StrictBind:            true,
			DHCPRefreshInterval:   Duration{30 * time.Second},
			ConnectTimeout:        Duration{10 * time.Second},
			TLSHandshakeTimeout:   Duration{10 * time.Second},
			ResponseHeaderTimeout: Duration{25 * time.Second},
			RequestTimeout:        Duration{45 * time.Second},
			UserAgent:             "cfworker-online/1.0",
		},
		DNS: DNSConfig{
			Mode:            "doh",
			Strategy:        "failover",
			FailClosed:      true,
			EgressInterface: "inherit",
			Cache: DNSCacheConfig{
				MinTTL:     Duration{60 * time.Second},
				MaxTTL:     Duration{3600 * time.Second},
				MaxEntries: 4096,
			},
			LocalStub: LocalStubConfig{
				Enabled:          false,
				ListenUDP:        "127.0.0.1:5353",
				ListenTCP:        "127.0.0.1:5353",
				AllowNonLoopback: false,
			},
		},
		Security: SecurityConfig{
			Mode:             "allowlist",
			RequireHTTPS:     true,
			AllowedPorts:     []int{443},
			BlockPrivateIPs:  true,
			MaxRedirects:     5,
			MaxResponseBytes: 25 * 1024 * 1024, // 25 MiB
		},
		Observability: ObservabilityConfig{
			Metrics: MetricsConfig{
				Enabled: false,
				Path:    "/metrics",
			},
		},
	}
}

// envPattern matches ${VAR} and ${VAR:-default}.
var envPattern = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}`)

// ExpandEnv substitutes ${VAR} and ${VAR:-default} expressions using the
// provided lookup function (typically os.LookupEnv).
func ExpandEnv(input []byte, lookup func(string) (string, bool)) ([]byte, []string) {
	var missing []string
	seenMissing := make(map[string]struct{})
	out := envPattern.ReplaceAllFunc(input, func(match []byte) []byte {
		sub := envPattern.FindSubmatch(match)
		name := string(sub[1])
		if val, ok := lookup(name); ok && val != "" {
			return []byte(val)
		}
		if len(sub) > 2 && bytes.Contains(match, []byte(":-")) {
			return sub[2]
		}
		if _, exists := seenMissing[name]; !exists {
			seenMissing[name] = struct{}{}
			missing = append(missing, name)
		}
		return nil
	})
	return out, missing
}

// Load reads, expands environment variables, parses, and validates a YAML config file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	return Parse(data)
}

// Parse expands ${ENV_VAR} references, strictly decodes YAML (rejecting unknown
// fields), applies defaults, and validates the resulting configuration.
func Parse(data []byte) (*Config, error) {
	return ParseWithEnv(data, os.LookupEnv)
}

// ParseWithEnv is like Parse but accepts a custom environment lookup function.
func ParseWithEnv(data []byte, lookup func(string) (string, bool)) (*Config, error) {
	expanded, missingEnv := ExpandEnv(data, lookup)

	cfg := DefaultConfig()
	dec := yaml.NewDecoder(bytes.NewReader(expanded))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config yaml: %w", err)
	}

	// Normalize per-item defaults that DefaultConfig cannot pre-populate for slices.
	for i := range cfg.Auth.Clients {
		if cfg.Auth.Clients[i].HMACSkewSeconds == 0 {
			cfg.Auth.Clients[i].HMACSkewSeconds = 60
		}
	}
	for i := range cfg.DNS.DoHUpstreams {
		if cfg.DNS.DoHUpstreams[i].Timeout.Duration == 0 {
			cfg.DNS.DoHUpstreams[i].Timeout = Duration{4 * time.Second}
		}
	}
	for i := range cfg.DNS.SplitRules {
		if cfg.DNS.SplitRules[i].Timeout.Duration == 0 {
			cfg.DNS.SplitRules[i].Timeout = Duration{3 * time.Second}
		}
	}
	if len(cfg.Security.AllowedPorts) == 0 {
		cfg.Security.AllowedPorts = []int{443}
	}
	if cfg.Observability.Metrics.Path == "" {
		cfg.Observability.Metrics.Path = "/metrics"
	}

	if err := cfg.Validate(); err != nil {
		if len(missingEnv) > 0 {
			return nil, fmt.Errorf("%w (unset env vars referenced in config: %s)", err, strings.Join(missingEnv, ", "))
		}
		return nil, err
	}
	return &cfg, nil
}

// Validate checks every security invariant and operational setting in Config.
func (c *Config) Validate() error {
	var errs []error

	// --- Server ---
	if err := validateListenAddr("server.listen", c.Server.Listen, c.Server.AllowNonLoopback); err != nil {
		errs = append(errs, err)
	}
	if c.Server.ReadTimeout.Duration <= 0 {
		errs = append(errs, errors.New("server.read_timeout must be > 0"))
	}
	if c.Server.WriteTimeout.Duration <= 0 {
		errs = append(errs, errors.New("server.write_timeout must be > 0"))
	}
	if c.Server.IdleTimeout.Duration <= 0 {
		errs = append(errs, errors.New("server.idle_timeout must be > 0"))
	}
	if c.Server.MaxConcurrency < 1 {
		errs = append(errs, errors.New("server.max_concurrency must be >= 1"))
	}
	if c.Server.MaxRequestBodyBytes < 1024 || c.Server.MaxRequestBodyBytes > 10*1024*1024 {
		errs = append(errs, errors.New("server.max_request_body_bytes must be between 1024 and 10485760"))
	}
	switch strings.ToLower(c.Server.LogLevel) {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("server.log_level %q must be debug, info, warn, or error", c.Server.LogLevel))
	}
	switch strings.ToLower(c.Server.LogFormat) {
	case "json", "text":
	default:
		errs = append(errs, fmt.Errorf("server.log_format %q must be json or text", c.Server.LogFormat))
	}

	// --- Auth ---
	if c.Auth.CloudflareAccess.Enabled {
		u, err := url.Parse(c.Auth.CloudflareAccess.TeamDomain)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			errs = append(errs, errors.New("auth.cloudflare_access.team_domain must be a valid https:// URL when enabled"))
		}
		if strings.TrimSpace(c.Auth.CloudflareAccess.AudienceTag) == "" {
			errs = append(errs, errors.New("auth.cloudflare_access.audience_tag is required when cloudflare_access is enabled"))
		}
		if c.Auth.CloudflareAccess.JWKSRefreshInterval.Duration <= 0 {
			errs = append(errs, errors.New("auth.cloudflare_access.jwks_refresh_interval must be > 0"))
		}
	}
	if len(c.Auth.Clients) == 0 {
		errs = append(errs, errors.New("auth.clients must configure at least one client"))
	}
	seenClients := make(map[string]struct{}, len(c.Auth.Clients))
	for i, cl := range c.Auth.Clients {
		name := strings.TrimSpace(cl.Name)
		if name == "" {
			errs = append(errs, fmt.Errorf("auth.clients[%d].name must not be empty", i))
		} else if _, dup := seenClients[name]; dup {
			errs = append(errs, fmt.Errorf("auth.clients[%d].name %q is duplicated", i, name))
		} else {
			seenClients[name] = struct{}{}
		}
		if len(cl.BearerToken) < 32 {
			errs = append(errs, fmt.Errorf("auth.clients[%d] (%s): bearer_token must be at least 32 characters", i, name))
		}
		if cl.HMACSkewSeconds <= 0 || cl.HMACSkewSeconds > 600 {
			errs = append(errs, fmt.Errorf("auth.clients[%d] (%s): hmac_skew_seconds must be between 1 and 600", i, name))
		}
		if cl.RateLimitRPM < 0 {
			errs = append(errs, fmt.Errorf("auth.clients[%d] (%s): rate_limit_rpm must be >= 0", i, name))
		}
	}

	// --- Egress ---
	switch strings.ToLower(c.Egress.IPFamily) {
	case "ipv4", "ipv6", "dual":
	default:
		errs = append(errs, fmt.Errorf("egress.ip_family %q must be ipv4, ipv6, or dual", c.Egress.IPFamily))
	}
	if c.Egress.SourceIP != "" {
		addr, err := netip.ParseAddr(strings.TrimSpace(c.Egress.SourceIP))
		if err != nil {
			errs = append(errs, fmt.Errorf("egress.source_ip %q is not a valid IP address: %w", c.Egress.SourceIP, err))
		} else {
			if c.Egress.IPFamily == "ipv4" && !addr.Is4() {
				errs = append(errs, fmt.Errorf("egress.source_ip %q is not IPv4 while egress.ip_family is ipv4", c.Egress.SourceIP))
			}
			if c.Egress.IPFamily == "ipv6" && !addr.Is6() {
				errs = append(errs, fmt.Errorf("egress.source_ip %q is not IPv6 while egress.ip_family is ipv6", c.Egress.SourceIP))
			}
		}
	}
	if c.Egress.StrictBind && strings.TrimSpace(c.Egress.Interface) == "" && strings.TrimSpace(c.Egress.SourceIP) == "" {
		errs = append(errs, errors.New("egress.strict_bind is true but neither egress.interface nor egress.source_ip is set"))
	}
	if c.Egress.DHCPRefreshInterval.Duration <= 0 {
		errs = append(errs, errors.New("egress.dhcp_refresh_interval must be > 0"))
	}
	if c.Egress.ConnectTimeout.Duration <= 0 || c.Egress.TLSHandshakeTimeout.Duration <= 0 ||
		c.Egress.ResponseHeaderTimeout.Duration <= 0 || c.Egress.RequestTimeout.Duration <= 0 {
		errs = append(errs, errors.New("egress timeouts must all be > 0"))
	}
	if c.Egress.UpstreamProxy != "" {
		pu, err := url.Parse(c.Egress.UpstreamProxy)
		if err != nil || pu.Host == "" {
			errs = append(errs, fmt.Errorf("egress.upstream_proxy %q is invalid", c.Egress.UpstreamProxy))
		} else {
			switch strings.ToLower(pu.Scheme) {
			case "http", "https", "socks5", "socks5h":
			default:
				errs = append(errs, fmt.Errorf("egress.upstream_proxy scheme %q must be http, https, socks5, or socks5h", pu.Scheme))
			}
		}
	}

	// --- DNS ---
	if strings.ToLower(c.DNS.Mode) != "doh" {
		errs = append(errs, fmt.Errorf("dns.mode %q must be \"doh\"", c.DNS.Mode))
	}
	switch strings.ToLower(c.DNS.Strategy) {
	case "failover", "fastest":
	default:
		errs = append(errs, fmt.Errorf("dns.strategy %q must be failover or fastest", c.DNS.Strategy))
	}
	if c.DNS.Cache.MinTTL.Duration <= 0 {
		errs = append(errs, errors.New("dns.cache.min_ttl must be > 0"))
	}
	if c.DNS.Cache.MaxTTL.Duration < c.DNS.Cache.MinTTL.Duration {
		errs = append(errs, errors.New("dns.cache.max_ttl must be >= dns.cache.min_ttl"))
	}
	if c.DNS.Cache.MaxEntries < 1 {
		errs = append(errs, errors.New("dns.cache.max_entries must be >= 1"))
	}
	if len(c.DNS.DoHUpstreams) == 0 {
		errs = append(errs, errors.New("dns.doh_upstreams must configure at least one DoH upstream"))
	}
	seenUpstreams := make(map[string]struct{}, len(c.DNS.DoHUpstreams))
	for i, up := range c.DNS.DoHUpstreams {
		name := strings.TrimSpace(up.Name)
		if name == "" {
			errs = append(errs, fmt.Errorf("dns.doh_upstreams[%d].name must not be empty", i))
		} else if _, dup := seenUpstreams[name]; dup {
			errs = append(errs, fmt.Errorf("dns.doh_upstreams[%d].name %q is duplicated", i, name))
		} else {
			seenUpstreams[name] = struct{}{}
		}
		u, err := url.Parse(up.URL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			errs = append(errs, fmt.Errorf("dns.doh_upstreams[%d] (%s): url must be a valid https:// URL", i, name))
		}
		if len(up.BootstrapIPs) == 0 {
			errs = append(errs, fmt.Errorf("dns.doh_upstreams[%d] (%s): bootstrap_ips must contain at least one IP", i, name))
		}
		for _, ipStr := range up.BootstrapIPs {
			if _, err := netip.ParseAddr(strings.TrimSpace(ipStr)); err != nil {
				errs = append(errs, fmt.Errorf("dns.doh_upstreams[%d] (%s): invalid bootstrap IP %q", i, name, ipStr))
			}
		}
		if up.Timeout.Duration <= 0 {
			errs = append(errs, fmt.Errorf("dns.doh_upstreams[%d] (%s): timeout must be > 0", i, name))
		}
	}
	if c.DNS.LocalStub.Enabled {
		if c.DNS.LocalStub.ListenUDP == "" && c.DNS.LocalStub.ListenTCP == "" {
			errs = append(errs, errors.New("dns.local_stub.enabled is true but neither listen_udp nor listen_tcp is set"))
		}
		if c.DNS.LocalStub.ListenUDP != "" {
			if err := validateListenAddr("dns.local_stub.listen_udp", c.DNS.LocalStub.ListenUDP, c.DNS.LocalStub.AllowNonLoopback); err != nil {
				errs = append(errs, err)
			}
		}
		if c.DNS.LocalStub.ListenTCP != "" {
			if err := validateListenAddr("dns.local_stub.listen_tcp", c.DNS.LocalStub.ListenTCP, c.DNS.LocalStub.AllowNonLoopback); err != nil {
				errs = append(errs, err)
			}
		}
	}
	for i, rule := range c.DNS.SplitRules {
		if strings.TrimSpace(rule.Suffix) == "" {
			errs = append(errs, fmt.Errorf("dns.split_rules[%d].suffix must not be empty", i))
		}
		if _, _, err := net.SplitHostPort(rule.Nameserver); err != nil {
			errs = append(errs, fmt.Errorf("dns.split_rules[%d].nameserver %q must be host:port", i, rule.Nameserver))
		}
	}

	// --- Security ---
	if strings.ToLower(c.Security.Mode) != "allowlist" {
		errs = append(errs, fmt.Errorf("security.mode %q must be \"allowlist\"", c.Security.Mode))
	}
	if !c.Security.RequireHTTPS {
		errs = append(errs, errors.New("security.require_https cannot be disabled"))
	}
	if !c.Security.BlockPrivateIPs {
		errs = append(errs, errors.New("security.block_private_ips cannot be disabled for public hosts"))
	}
	if c.Security.MaxRedirects < 0 || c.Security.MaxRedirects > 20 {
		errs = append(errs, errors.New("security.max_redirects must be between 0 and 20"))
	}
	if c.Security.MaxResponseBytes <= 0 {
		errs = append(errs, errors.New("security.max_response_bytes must be > 0"))
	}
	for _, p := range c.Security.AllowedPorts {
		if p < 1 || p > 65535 {
			errs = append(errs, fmt.Errorf("security.allowed_ports contains invalid port %d", p))
		}
	}
	for i, h := range c.Security.AllowedHosts {
		if err := validateHostRule(h); err != nil {
			errs = append(errs, fmt.Errorf("security.allowed_hosts[%d]: %w", i, err))
		}
	}
	for i, pph := range c.Security.PathPinnedHosts {
		if err := validateHostRule(pph.Host); err != nil {
			errs = append(errs, fmt.Errorf("security.path_pinned_hosts[%d].host: %w", i, err))
		}
		if len(pph.PathPrefixes) == 0 {
			errs = append(errs, fmt.Errorf("security.path_pinned_hosts[%d].path_prefixes must not be empty", i))
		}
		for j, pref := range pph.PathPrefixes {
			if !strings.HasPrefix(pref, "/") {
				errs = append(errs, fmt.Errorf("security.path_pinned_hosts[%d].path_prefixes[%d] %q must start with '/'", i, j, pref))
			}
		}
	}

	// --- Observability ---
	if c.Observability.Metrics.Enabled {
		if !strings.HasPrefix(c.Observability.Metrics.Path, "/") {
			errs = append(errs, errors.New("observability.metrics.path must start with '/'"))
		}
		if c.Observability.Metrics.Listen != "" {
			if err := validateListenAddr("observability.metrics.listen", c.Observability.Metrics.Listen, c.Server.AllowNonLoopback); err != nil {
				errs = append(errs, err)
			}
		}
	}

	return errors.Join(errs...)
}

func validateHostRule(pattern string) error {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" {
		return errors.New("host pattern must not be empty")
	}
	if strings.Contains(p, "://") || strings.Contains(p, "/") || strings.ContainsAny(p, " \t\r\n") {
		return fmt.Errorf("invalid host pattern %q", pattern)
	}
	if strings.HasPrefix(p, "*.") {
		rest := p[2:]
		if rest == "" || strings.Contains(rest, "*") || !strings.Contains(rest, ".") {
			return fmt.Errorf("invalid wildcard host pattern %q", pattern)
		}
		return nil
	}
	if strings.Contains(p, "*") {
		return fmt.Errorf("wildcard '*' is only allowed as a leading '*.' suffix match in %q", pattern)
	}
	return nil
}

// IsLoopbackHost reports whether host is a loopback address or localhost.
func IsLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if strings.EqualFold(h, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}

func validateListenAddr(field, addr string, allowNonLoopback bool) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("%s %q must be host:port: %w", field, addr, err)
	}
	if port == "" {
		return fmt.Errorf("%s %q must include a port", field, addr)
	}
	if !allowNonLoopback {
		if host == "" || !IsLoopbackHost(host) {
			return fmt.Errorf("%s %q must bind to loopback (127.0.0.1 / ::1 / localhost) unless allow_non_loopback is true", field, addr)
		}
	}
	return nil
}
