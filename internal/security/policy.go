package security

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/sudogeeker/cfworker-online/internal/config"
)

var (
	ErrHTTPSRequired  = errors.New("only https:// URLs without embedded credentials are permitted")
	ErrHostNotAllowed = errors.New("target host or port is not allowed by security policy")
	ErrPathNotAllowed = errors.New("target path is not allowed for this host")
)

// ValidatedURL holds a normalized, policy-approved target URL.
type ValidatedURL struct {
	URL      *url.URL
	Host     string // Lowercase hostname without port or trailing dot
	Port     string // Explicit numeric port (e.g. "443")
	HostPort string // Canonical host:port for dialing
	Path     string // Normalized path
}

// Policy enforces URL scheme, port, host allowlist, and path-pinning rules.
type Policy struct {
	requireHTTPS    bool
	allowedPorts    map[int]struct{}
	exactHosts      map[string]struct{}
	wildcardSuffix  []string // stored with leading dot, e.g. ".sciencedirectassets.com"
	pathPinnedRules []compiledPathRule
}

type compiledPathRule struct {
	exactHost      string
	wildcardSuffix string
	prefixes       []string
}

// NewPolicy compiles a SecurityConfig into an immutable Policy matcher.
func NewPolicy(cfg config.SecurityConfig) *Policy {
	return buildPolicy(cfg.RequireHTTPS, cfg.AllowedPorts, cfg.AllowedHosts, cfg.PathPinnedHosts)
}

// NewClientPolicy builds a scoped Policy for a client if it defines host/path
// overrides, or returns basePolicy when no overrides are configured.
func NewClientPolicy(baseCfg config.SecurityConfig, basePolicy *Policy, client config.ClientConfig) *Policy {
	if len(client.AllowedHosts) == 0 && len(client.PathPinnedHosts) == 0 {
		return basePolicy
	}
	return buildPolicy(baseCfg.RequireHTTPS, baseCfg.AllowedPorts, client.AllowedHosts, client.PathPinnedHosts)
}

func buildPolicy(requireHTTPS bool, allowedPorts []int, allowedHosts []string, pinned []config.PathPinnedHost) *Policy {
	p := &Policy{
		requireHTTPS: requireHTTPS,
		allowedPorts: make(map[int]struct{}, len(allowedPorts)),
		exactHosts:   make(map[string]struct{}, len(allowedHosts)),
	}
	if len(allowedPorts) == 0 {
		p.allowedPorts[443] = struct{}{}
	} else {
		for _, port := range allowedPorts {
			p.allowedPorts[port] = struct{}{}
		}
	}

	for _, raw := range allowedHosts {
		h := normalizeHost(raw)
		if h == "" {
			continue
		}
		if strings.HasPrefix(h, "*.") {
			p.wildcardSuffix = append(p.wildcardSuffix, h[1:]) // ".example.com"
		} else {
			p.exactHosts[h] = struct{}{}
		}
	}

	for _, rule := range pinned {
		h := normalizeHost(rule.Host)
		if h == "" || len(rule.PathPrefixes) == 0 {
			continue
		}
		cr := compiledPathRule{
			prefixes: append([]string(nil), rule.PathPrefixes...),
		}
		if strings.HasPrefix(h, "*.") {
			cr.wildcardSuffix = h[1:]
		} else {
			cr.exactHost = h
		}
		p.pathPinnedRules = append(p.pathPinnedRules, cr)
	}
	return p
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	return h
}

// ValidateURL parses and validates rawURL against scheme, credentials, port,
// host allowlist, and path-pinning rules.
func (p *Policy) ValidateURL(rawURL string) (*ValidatedURL, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, fmt.Errorf("%w: empty URL", ErrHTTPSRequired)
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHTTPSRequired, err)
	}
	if p.requireHTTPS && !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("%w: scheme %q is rejected", ErrHTTPSRequired, u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: embedded userinfo is forbidden", ErrHTTPSRequired)
	}
	if u.Opaque != "" {
		return nil, fmt.Errorf("%w: opaque URLs are forbidden", ErrHTTPSRequired)
	}

	host := normalizeHost(u.Hostname())
	if host == "" || strings.ContainsAny(host, " \t\r\n/\\") {
		return nil, fmt.Errorf("%w: missing or malformed host", ErrHostNotAllowed)
	}

	portNum := 443
	portStr := u.Port()
	if portStr != "" {
		parsedPort, err := strconv.Atoi(portStr)
		if err != nil || parsedPort < 1 || parsedPort > 65535 {
			return nil, fmt.Errorf("%w: invalid port %q", ErrHostNotAllowed, portStr)
		}
		portNum = parsedPort
	}
	if _, ok := p.allowedPorts[portNum]; !ok {
		return nil, fmt.Errorf("%w: port %d is not permitted", ErrHostNotAllowed, portNum)
	}
	portStr = strconv.Itoa(portNum)

	// Normalize path cleanly to prevent /allowed/../secret traversal bypasses.
	reqPath := u.EscapedPath()
	if reqPath == "" {
		reqPath = "/"
	}
	cleanPath := cleanURLPath(reqPath)

	// 1. Check general host allowlist (allows any path on this host).
	if p.matchesAllowedHost(host) {
		return &ValidatedURL{
			URL:      u,
			Host:     host,
			Port:     portStr,
			HostPort: joinHostPort(host, portStr),
			Path:     cleanPath,
		}, nil
	}

	// 2. Check path-pinned host rules.
	matchedPinnedHost := false
	for _, rule := range p.pathPinnedRules {
		if rule.matchesHost(host) {
			matchedPinnedHost = true
			for _, prefix := range rule.prefixes {
				if matchPathPrefix(cleanPath, prefix) {
					return &ValidatedURL{
						URL:      u,
						Host:     host,
						Port:     portStr,
						HostPort: joinHostPort(host, portStr),
						Path:     cleanPath,
					}, nil
				}
			}
		}
	}

	if matchedPinnedHost {
		return nil, fmt.Errorf("%w: %s%s", ErrPathNotAllowed, host, cleanPath)
	}
	return nil, fmt.Errorf("%w: %s", ErrHostNotAllowed, host)
}

func (p *Policy) matchesAllowedHost(host string) bool {
	if _, ok := p.exactHosts[host]; ok {
		return true
	}
	for _, suffix := range p.wildcardSuffix {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return true
		}
	}
	return false
}

func (r compiledPathRule) matchesHost(host string) bool {
	if r.exactHost != "" {
		return host == r.exactHost
	}
	return r.wildcardSuffix != "" && strings.HasSuffix(host, r.wildcardSuffix) && len(host) > len(r.wildcardSuffix)
}

func cleanURLPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	hasTrailingSlash := strings.HasSuffix(p, "/")
	cleaned := path.Clean(p)
	if hasTrailingSlash && !strings.HasSuffix(cleaned, "/") {
		cleaned += "/"
	}
	return cleaned
}

// matchPathPrefix matches either a literal prefix (e.g. "/mlresearch/") or a
// segment-glob prefix (e.g. "/mlresearch/v*/").
func matchPathPrefix(targetPath, prefixPattern string) bool {
	if !strings.ContainsAny(prefixPattern, "*?") {
		return strings.HasPrefix(targetPath, prefixPattern)
	}

	// Segment-wise glob matching for patterns like "/mlresearch/v*/".
	patSegs := splitPathSegments(prefixPattern)
	pathSegs := splitPathSegments(targetPath)

	// If pattern ends with "/", target must have at least all pattern segments
	// (either exact directory with trailing slash or a file beneath it).
	if len(pathSegs) < len(patSegs) {
		return false
	}
	for i, ps := range patSegs {
		matched, err := path.Match(ps, pathSegs[i])
		if err != nil || !matched {
			return false
		}
	}
	if strings.HasSuffix(prefixPattern, "/") && len(pathSegs) == len(patSegs) && !strings.HasSuffix(targetPath, "/") {
		return false
	}
	return true
}

func splitPathSegments(p string) []string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func joinHostPort(host, port string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + port
	}
	return host + ":" + port
}
