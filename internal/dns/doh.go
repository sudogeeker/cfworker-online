package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/sudogeeker/cfworker-online/internal/config"
	"github.com/sudogeeker/cfworker-online/internal/observability"
)

// ErrDoHFailed indicates encrypted DNS resolution failed across all configured upstreams.
var ErrDoHFailed = errors.New("DoH DNS resolution failed")

const maxDNSMessageBytes = 64 * 1024

// DialContextFunc abstracts NIC-bound dialing for DoH and split-horizon connections.
type DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// ResolveResult represents a resolved hostname along with diagnostic provenance.
type ResolveResult struct {
	Addrs  []netip.Addr
	Source string // "doh:<name>", "cache", "split:<ns>", "literal", or "system"
	TTL    time.Duration
}

// UpstreamProbeResult describes a single DoH upstream health probe.
type UpstreamProbeResult struct {
	Name    string        `json:"name"`
	URL     string        `json:"url"`
	OK      bool          `json:"ok"`
	Latency time.Duration `json:"latency"`
	Addrs   []string      `json:"addrs,omitempty"`
	Error   string        `json:"error,omitempty"`
}

type dohUpstream struct {
	name         string
	rawURL       string
	host         string
	port         string
	bootstrapIPs []netip.Addr
	timeout      time.Duration
	client       *http.Client
	rr           atomic.Uint64
}

type splitRule struct {
	suffix     string
	nameserver string
	timeout    time.Duration
}

// Resolver performs bootstrap-pinned RFC 8484 DoH resolution with bounded LRU
// caching, failover/fastest strategies, fail-closed semantics, and split-horizon rules.
type Resolver struct {
	strategy   string
	failClosed bool
	upstreams  []*dohUpstream
	splitRules []splitRule
	dialCtx    DialContextFunc
	ipCache    *TTLCache[[]netip.Addr]
	rawCache   *TTLCache[[]byte]
	logger     *slog.Logger
	metrics    *observability.Metrics

	lastHealthy atomic.Bool
}

// ResolverOption allows optional customization (e.g. custom root CAs in tests).
type ResolverOption func(*resolverOpts)

type resolverOpts struct {
	tlsConfigMutator func(*tls.Config)
}

// WithTLSConfigMutator customizes the DoH upstream TLS configuration (intended for tests).
func WithTLSConfigMutator(fn func(*tls.Config)) ResolverOption {
	return func(o *resolverOpts) {
		o.tlsConfigMutator = fn
	}
}

// NewResolver constructs an RFC 8484 DoH resolver using dialCtx for outbound connections.
func NewResolver(
	cfg config.DNSConfig,
	dialCtx DialContextFunc,
	logger *slog.Logger,
	metrics *observability.Metrics,
	opts ...ResolverOption,
) (*Resolver, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if dialCtx == nil {
		d := &net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
		dialCtx = d.DialContext
	}
	var ro resolverOpts
	for _, opt := range opts {
		opt(&ro)
	}

	if len(cfg.DoHUpstreams) == 0 {
		return nil, errors.New("at least one DoH upstream is required")
	}

	upstreams := make([]*dohUpstream, 0, len(cfg.DoHUpstreams))
	for _, ucfg := range cfg.DoHUpstreams {
		parsed, err := url.Parse(ucfg.URL)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" {
			return nil, fmt.Errorf("invalid DoH upstream URL %q", ucfg.URL)
		}
		port := parsed.Port()
		if port == "" {
			port = "443"
		}
		bootIPs := make([]netip.Addr, 0, len(ucfg.BootstrapIPs))
		for _, ipStr := range ucfg.BootstrapIPs {
			addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
			if err != nil {
				return nil, fmt.Errorf("invalid bootstrap IP %q for upstream %q: %w", ipStr, ucfg.Name, err)
			}
			bootIPs = append(bootIPs, addr.Unmap())
		}
		if len(bootIPs) == 0 {
			return nil, fmt.Errorf("DoH upstream %q has no bootstrap IPs", ucfg.Name)
		}

		up := &dohUpstream{
			name:         ucfg.Name,
			rawURL:       ucfg.URL,
			host:         parsed.Hostname(),
			port:         port,
			bootstrapIPs: bootIPs,
			timeout:      ucfg.Timeout.Duration,
		}
		if up.timeout <= 0 {
			up.timeout = 4 * time.Second
		}

		tlsCfg := &tls.Config{
			ServerName: up.host,
			MinVersion: tls.VersionTLS12,
		}
		if ro.tlsConfigMutator != nil {
			ro.tlsConfigMutator(tlsCfg)
		}

		tr := &http.Transport{
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          16,
			MaxIdleConnsPerHost:   8,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   up.timeout,
			ResponseHeaderTimeout: up.timeout,
			TLSClientConfig:       tlsCfg,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				// Always dial pinned bootstrap IPs directly, bypassing OS DNS completely.
				return up.dialBootstrap(ctx, dialCtx, network)
			},
		}
		up.client = &http.Client{
			Transport: tr,
			Timeout:   up.timeout,
		}
		upstreams = append(upstreams, up)
	}

	splits := make([]splitRule, 0, len(cfg.SplitRules))
	for _, sr := range cfg.SplitRules {
		suffix := strings.ToLower(strings.TrimSpace(sr.Suffix))
		if !strings.HasPrefix(suffix, ".") {
			suffix = "." + suffix
		}
		t := sr.Timeout.Duration
		if t <= 0 {
			t = 3 * time.Second
		}
		splits = append(splits, splitRule{
			suffix:     suffix,
			nameserver: sr.Nameserver,
			timeout:    t,
		})
	}

	minTTL := cfg.Cache.MinTTL.Duration
	maxTTL := cfg.Cache.MaxTTL.Duration
	maxEntries := cfg.Cache.MaxEntries
	if maxEntries <= 0 {
		maxEntries = 4096
	}

	r := &Resolver{
		strategy:   strings.ToLower(cfg.Strategy),
		failClosed: cfg.FailClosed,
		upstreams:  upstreams,
		splitRules: splits,
		dialCtx:    dialCtx,
		ipCache:    NewTTLCache[[]netip.Addr](maxEntries, minTTL, maxTTL),
		rawCache:   NewTTLCache[[]byte](maxEntries, minTTL, maxTTL),
		logger:     logger,
		metrics:    metrics,
	}
	if r.strategy == "" {
		r.strategy = "failover"
	}
	r.lastHealthy.Store(true)
	return r, nil
}

func (u *dohUpstream) dialBootstrap(ctx context.Context, dialCtx DialContextFunc, network string) (net.Conn, error) {
	n := len(u.bootstrapIPs)
	start := int(u.rr.Add(1)-1) % n
	var lastErr error
	for i := 0; i < n; i++ {
		ip := u.bootstrapIPs[(start+i)%n]
		addr := net.JoinHostPort(ip.String(), u.port)
		conn, err := dialCtx(ctx, network, addr)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("dial DoH bootstrap %s: %w", u.name, lastErr)
}

// Healthy reports the last observed DoH resolution health state.
func (r *Resolver) Healthy() bool {
	return r.lastHealthy.Load()
}

// LookupIP resolves host into IP addresses filtered by ipFamily ("ipv4", "ipv6", "dual").
func (r *Resolver) LookupIP(ctx context.Context, host, ipFamily string) (*ResolveResult, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return nil, fmt.Errorf("%w: empty hostname", ErrDoHFailed)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return &ResolveResult{
			Addrs:  []netip.Addr{ip.Unmap()},
			Source: "literal",
		}, nil
	}

	family := strings.ToLower(strings.TrimSpace(ipFamily))
	if family == "" {
		family = "ipv4"
	}

	cacheKey := family + "|" + host
	if cached, rem, ok := r.ipCache.Get(cacheKey); ok {
		r.metrics.RecordDNSQuery("cache", "ok")
		return &ResolveResult{
			Addrs:  append([]netip.Addr(nil), cached...),
			Source: "cache",
			TTL:    rem,
		}, nil
	}

	// Check split-horizon suffix rules first.
	if rule, ok := r.matchSplitRule(host); ok {
		addrs, ttl, err := r.lookupSplit(ctx, host, family, rule)
		if err != nil {
			r.metrics.RecordDNSQuery("split", "error")
			return nil, fmt.Errorf("%w: split rule %s: %v", ErrDoHFailed, rule.nameserver, err)
		}
		r.ipCache.Set(cacheKey, addrs, ttl)
		r.metrics.SetDNSCacheEntries(r.ipCache.Len())
		r.metrics.RecordDNSQuery("split:"+rule.nameserver, "ok")
		return &ResolveResult{
			Addrs:  append([]netip.Addr(nil), addrs...),
			Source: "split:" + rule.nameserver,
			TTL:    r.ipCache.ClampTTL(ttl),
		}, nil
	}

	addrs, source, ttl, err := r.lookupDoH(ctx, host, family)
	if err != nil {
		r.lastHealthy.Store(false)
		r.metrics.RecordDNSQuery("doh", "error")
		if !r.failClosed {
			r.logger.Warn("DoH failed and fail_closed=false; falling back to system resolver", "host", host, "error", err)
			sysAddrs, serr := r.lookupSystemFallback(ctx, host, family)
			if serr == nil && len(sysAddrs) > 0 {
				r.metrics.RecordDNSQuery("system", "ok")
				return &ResolveResult{Addrs: sysAddrs, Source: "system"}, nil
			}
		}
		return nil, fmt.Errorf("%w: %v", ErrDoHFailed, err)
	}

	r.lastHealthy.Store(true)
	r.ipCache.Set(cacheKey, addrs, ttl)
	r.metrics.SetDNSCacheEntries(r.ipCache.Len())
	r.metrics.RecordDNSQuery(source, "ok")

	return &ResolveResult{
		Addrs:  append([]netip.Addr(nil), addrs...),
		Source: source,
		TTL:    r.ipCache.ClampTTL(ttl),
	}, nil
}

func (r *Resolver) lookupDoH(ctx context.Context, host, family string) ([]netip.Addr, string, time.Duration, error) {
	switch family {
	case "ipv4":
		return r.queryFamily(ctx, host, dnsmessage.TypeA)
	case "ipv6":
		return r.queryFamily(ctx, host, dnsmessage.TypeAAAA)
	case "dual":
		type res struct {
			addrs  []netip.Addr
			source string
			ttl    time.Duration
			err    error
		}
		ch4 := make(chan res, 1)
		ch6 := make(chan res, 1)
		go func() {
			a, s, t, e := r.queryFamily(ctx, host, dnsmessage.TypeA)
			ch4 <- res{a, s, t, e}
		}()
		go func() {
			a, s, t, e := r.queryFamily(ctx, host, dnsmessage.TypeAAAA)
			ch6 <- res{a, s, t, e}
		}()
		r4 := <-ch4
		r6 := <-ch6

		var combined []netip.Addr
		var source string
		var minTTL time.Duration
		if r4.err == nil && len(r4.addrs) > 0 {
			combined = append(combined, r4.addrs...)
			source = r4.source
			minTTL = r4.ttl
		}
		if r6.err == nil && len(r6.addrs) > 0 {
			combined = append(combined, r6.addrs...)
			if source == "" {
				source = r6.source
			}
			if minTTL == 0 || (r6.ttl > 0 && r6.ttl < minTTL) {
				minTTL = r6.ttl
			}
		}
		if len(combined) == 0 {
			return nil, "", 0, errors.Join(r4.err, r6.err)
		}
		return combined, source, minTTL, nil
	default:
		return nil, "", 0, fmt.Errorf("unsupported ip_family %q", family)
	}
}

func (r *Resolver) queryFamily(ctx context.Context, host string, qtype dnsmessage.Type) ([]netip.Addr, string, time.Duration, error) {
	wireQuery, err := buildDNSQuery(host, qtype)
	if err != nil {
		return nil, "", 0, err
	}
	wireResp, upName, err := r.exchangeDoH(ctx, wireQuery)
	if err != nil {
		return nil, "", 0, err
	}
	addrs, ttl, err := parseIPAnswers(wireResp, qtype)
	if err != nil {
		return nil, "", 0, err
	}
	if len(addrs) == 0 {
		return nil, "", 0, fmt.Errorf("no %s records found for %s", qtype, host)
	}
	return addrs, "doh:" + upName, ttl, nil
}

// ExchangeRaw forwards a raw RFC 1035 DNS wire query through the DoH upstream
// pool (or matching split-horizon rule) with caching and transaction ID preservation.
func (r *Resolver) ExchangeRaw(ctx context.Context, wireQuery []byte) ([]byte, string, error) {
	if len(wireQuery) < 12 || len(wireQuery) > maxDNSMessageBytes {
		return nil, "", errors.New("malformed DNS query message")
	}

	origID := binary.BigEndian.Uint16(wireQuery[:2])
	qname, qtype, qclass, hasQ := extractFirstQuestion(wireQuery)

	if hasQ {
		cacheKey := fmt.Sprintf("raw|%s|%d|%d", qname, qtype, qclass)
		if cached, _, ok := r.rawCache.Get(cacheKey); ok {
			out := append([]byte(nil), cached...)
			if len(out) >= 2 {
				binary.BigEndian.PutUint16(out[:2], origID)
			}
			r.metrics.RecordDNSQuery("cache", "ok")
			return out, "cache", nil
		}

		// Split-horizon check for local stub queries.
		if rule, ok := r.matchSplitRule(qname); ok {
			resp, err := r.exchangeRawUDPOrTCP(ctx, rule.nameserver, rule.timeout, wireQuery)
			if err != nil {
				r.metrics.RecordDNSQuery("split", "error")
				return nil, "", err
			}
			if ttl := extractMinAnswerTTL(resp); ttl > 0 {
				r.rawCache.Set(cacheKey, append([]byte(nil), resp...), ttl)
			}
			r.metrics.RecordDNSQuery("split:"+rule.nameserver, "ok")
			return resp, "split:" + rule.nameserver, nil
		}

		// RFC 8484 §4.1 recommends zeroing query ID for upstream HTTP caching.
		normalizedQuery := append([]byte(nil), wireQuery...)
		binary.BigEndian.PutUint16(normalizedQuery[:2], 0)

		resp, upName, err := r.exchangeDoH(ctx, normalizedQuery)
		if err != nil {
			r.lastHealthy.Store(false)
			r.metrics.RecordDNSQuery("doh", "error")
			return nil, "", err
		}
		r.lastHealthy.Store(true)
		if ttl := extractMinAnswerTTL(resp); ttl > 0 {
			r.rawCache.Set(cacheKey, append([]byte(nil), resp...), ttl)
		}
		out := append([]byte(nil), resp...)
		if len(out) >= 2 {
			binary.BigEndian.PutUint16(out[:2], origID)
		}
		r.metrics.RecordDNSQuery("doh:"+upName, "ok")
		return out, "doh:" + upName, nil
	}

	resp, upName, err := r.exchangeDoH(ctx, wireQuery)
	if err != nil {
		return nil, "", err
	}
	if len(resp) >= 2 {
		binary.BigEndian.PutUint16(resp[:2], origID)
	}
	return resp, "doh:" + upName, nil
}

func (r *Resolver) exchangeDoH(ctx context.Context, wireQuery []byte) ([]byte, string, error) {
	if r.strategy == "fastest" && len(r.upstreams) > 1 {
		return r.exchangeFastest(ctx, wireQuery)
	}
	return r.exchangeFailover(ctx, wireQuery)
}

func (r *Resolver) exchangeFailover(ctx context.Context, wireQuery []byte) ([]byte, string, error) {
	var errs []error
	for _, up := range r.upstreams {
		resp, err := up.exchange(ctx, wireQuery)
		if err == nil {
			return resp, up.name, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", up.name, err))
	}
	return nil, "", errors.Join(errs...)
}

func (r *Resolver) exchangeFastest(ctx context.Context, wireQuery []byte) ([]byte, string, error) {
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		resp []byte
		name string
		err  error
	}
	ch := make(chan result, len(r.upstreams))
	var wg sync.WaitGroup
	for _, up := range r.upstreams {
		wg.Add(1)
		go func(u *dohUpstream) {
			defer wg.Done()
			resp, err := u.exchange(raceCtx, wireQuery)
			ch <- result{resp: resp, name: u.name, err: err}
		}(up)
	}

	go func() {
		wg.Wait()
		close(ch)
	}()

	var errs []error
	for res := range ch {
		if res.err == nil {
			cancel()
			return res.resp, res.name, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", res.name, res.err))
	}
	return nil, "", errors.Join(errs...)
}

func (u *dohUpstream) exchange(ctx context.Context, wireQuery []byte) ([]byte, error) {
	qctx, cancel := context.WithTimeout(ctx, u.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(qctx, http.MethodPost, u.rawURL, bytes.NewReader(wireQuery))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSMessageBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxDNSMessageBytes {
		return nil, errors.New("DoH response exceeds 64 KiB limit")
	}
	if len(body) < 12 {
		return nil, errors.New("DoH response truncated (< 12 bytes)")
	}
	return body, nil
}

// ProbeUpstreams checks every configured DoH upstream independently.
func (r *Resolver) ProbeUpstreams(ctx context.Context, testDomain string) []UpstreamProbeResult {
	if testDomain == "" {
		testDomain = "cloudflare.com"
	}
	wireQuery, _ := buildDNSQuery(testDomain, dnsmessage.TypeA)
	results := make([]UpstreamProbeResult, len(r.upstreams))
	for i, up := range r.upstreams {
		start := time.Now()
		resp, err := up.exchange(ctx, wireQuery)
		lat := time.Since(start)
		pr := UpstreamProbeResult{
			Name:    up.name,
			URL:     up.rawURL,
			Latency: lat,
		}
		if err != nil {
			pr.Error = err.Error()
		} else {
			addrs, _, perr := parseIPAnswers(resp, dnsmessage.TypeA)
			if perr != nil {
				pr.Error = perr.Error()
			} else if len(addrs) == 0 {
				pr.Error = "no A records returned"
			} else {
				pr.OK = true
				for _, a := range addrs {
					pr.Addrs = append(pr.Addrs, a.String())
				}
			}
		}
		results[i] = pr
	}
	return results
}

func (r *Resolver) matchSplitRule(host string) (splitRule, bool) {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, sr := range r.splitRules {
		if strings.HasSuffix(h, sr.suffix) || "."+h == sr.suffix {
			return sr, true
		}
	}
	return splitRule{}, false
}

func (r *Resolver) lookupSplit(ctx context.Context, host, family string, rule splitRule) ([]netip.Addr, time.Duration, error) {
	queryType := func(qt dnsmessage.Type) ([]netip.Addr, time.Duration, error) {
		q, err := buildDNSQuery(host, qt)
		if err != nil {
			return nil, 0, err
		}
		resp, err := r.exchangeRawUDPOrTCP(ctx, rule.nameserver, rule.timeout, q)
		if err != nil {
			return nil, 0, err
		}
		return parseIPAnswers(resp, qt)
	}

	switch family {
	case "ipv4":
		addrs, ttl, err := queryType(dnsmessage.TypeA)
		if err == nil && len(addrs) == 0 {
			return nil, 0, fmt.Errorf("no A records from split nameserver %s", rule.nameserver)
		}
		return addrs, ttl, err
	case "ipv6":
		addrs, ttl, err := queryType(dnsmessage.TypeAAAA)
		if err == nil && len(addrs) == 0 {
			return nil, 0, fmt.Errorf("no AAAA records from split nameserver %s", rule.nameserver)
		}
		return addrs, ttl, err
	default:
		a4, t4, e4 := queryType(dnsmessage.TypeA)
		a6, t6, e6 := queryType(dnsmessage.TypeAAAA)
		var out []netip.Addr
		var minTTL time.Duration
		if e4 == nil {
			out = append(out, a4...)
			minTTL = t4
		}
		if e6 == nil {
			out = append(out, a6...)
			if minTTL == 0 || (t6 > 0 && t6 < minTTL) {
				minTTL = t6
			}
		}
		if len(out) == 0 {
			return nil, 0, errors.Join(e4, e6)
		}
		return out, minTTL, nil
	}
}

func (r *Resolver) exchangeRawUDPOrTCP(ctx context.Context, nameserver string, timeout time.Duration, wireQuery []byte) ([]byte, error) {
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := r.dialCtx(qctx, "udp", nameserver)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := qctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	if _, err := conn.Write(wireQuery); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	resp := buf[:n]

	// Retry over TCP if TC (truncation) bit is set in flags byte 2 (0x02).
	if len(resp) >= 3 && resp[2]&0x02 != 0 {
		tconn, err := r.dialCtx(qctx, "tcp", nameserver)
		if err != nil {
			return resp, nil
		}
		defer func() { _ = tconn.Close() }()
		if dl, ok := qctx.Deadline(); ok {
			_ = tconn.SetDeadline(dl)
		}
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(wireQuery)))
		if _, err := tconn.Write(lenBuf[:]); err != nil {
			return nil, err
		}
		if _, err := tconn.Write(wireQuery); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(tconn, lenBuf[:]); err != nil {
			return nil, err
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen > maxDNSMessageBytes {
			return nil, errors.New("TCP DNS response too large")
		}
		tcpResp := make([]byte, respLen)
		if _, err := io.ReadFull(tconn, tcpResp); err != nil {
			return nil, err
		}
		return tcpResp, nil
	}
	return resp, nil
}

func (r *Resolver) lookupSystemFallback(ctx context.Context, host, family string) ([]netip.Addr, error) {
	netType := "ip"
	switch family {
	case "ipv4":
		netType = "ip4"
	case "ipv6":
		netType = "ip6"
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, netType, host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.Unmap())
	}
	return out, nil
}

func buildDNSQuery(host string, qtype dnsmessage.Type) ([]byte, error) {
	fqdn := strings.TrimSuffix(host, ".") + "."
	name, err := dnsmessage.NewName(fqdn)
	if err != nil {
		return nil, fmt.Errorf("invalid DNS name %q: %w", host, err)
	}
	b := dnsmessage.NewBuilder(make([]byte, 0, 128), dnsmessage.Header{
		ID:               0, // RFC 8484 §4.1
		RecursionDesired: true,
	})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{
		Name:  name,
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		return nil, err
	}
	return b.Finish()
}

func parseIPAnswers(wire []byte, qtype dnsmessage.Type) ([]netip.Addr, time.Duration, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(wire)
	if err != nil {
		return nil, 0, fmt.Errorf("parse DNS header: %w", err)
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		return nil, 0, fmt.Errorf("DNS query failed with RCode=%s", hdr.RCode.String())
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, 0, fmt.Errorf("skip DNS questions: %w", err)
	}

	var addrs []netip.Addr
	var minTTL time.Duration
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, 0, fmt.Errorf("read DNS answer header: %w", err)
		}
		ttl := time.Duration(rh.TTL) * time.Second
		switch rh.Type {
		case dnsmessage.TypeA:
			rec, err := p.AResource()
			if err != nil {
				return nil, 0, err
			}
			if qtype == dnsmessage.TypeA {
				addrs = append(addrs, netip.AddrFrom4(rec.A))
				if minTTL == 0 || ttl < minTTL {
					minTTL = ttl
				}
			}
		case dnsmessage.TypeAAAA:
			rec, err := p.AAAAResource()
			if err != nil {
				return nil, 0, err
			}
			if qtype == dnsmessage.TypeAAAA {
				addrs = append(addrs, netip.AddrFrom16(rec.AAAA))
				if minTTL == 0 || ttl < minTTL {
					minTTL = ttl
				}
			}
		default:
			if err := p.SkipAnswer(); err != nil {
				return nil, 0, err
			}
		}
	}
	return addrs, minTTL, nil
}

func extractFirstQuestion(wire []byte) (name string, qtype dnsmessage.Type, qclass dnsmessage.Class, ok bool) {
	var p dnsmessage.Parser
	if _, err := p.Start(wire); err != nil {
		return "", 0, 0, false
	}
	q, err := p.Question()
	if err != nil {
		return "", 0, 0, false
	}
	return strings.ToLower(strings.TrimSuffix(q.Name.String(), ".")), q.Type, q.Class, true
}

func extractMinAnswerTTL(wire []byte) time.Duration {
	var p dnsmessage.Parser
	hdr, err := p.Start(wire)
	if err != nil || hdr.RCode != dnsmessage.RCodeSuccess {
		return 0
	}
	if err := p.SkipAllQuestions(); err != nil {
		return 0
	}
	var minTTL time.Duration
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			break
		}
		ttl := time.Duration(rh.TTL) * time.Second
		if minTTL == 0 || ttl < minTTL {
			minTTL = ttl
		}
		if err := p.SkipAnswer(); err != nil {
			break
		}
	}
	return minTTL
}
