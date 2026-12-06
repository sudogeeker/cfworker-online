package observability

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sudogeeker/cfworker-online/internal/version"
)

// Metrics provides zero-dependency Prometheus text exposition metrics for
// cfworker-online without adding external client bloat.
type Metrics struct {
	mu            sync.RWMutex
	requests      map[reqKey]*atomic.Uint64
	errors        map[string]*atomic.Uint64
	dnsQueries    map[dnsKey]*atomic.Uint64
	egressRefresh map[string]*atomic.Uint64
	configReloads map[string]*atomic.Uint64
	inflight      atomic.Int64
	upstreamBytes atomic.Uint64
	dnsCacheCount atomic.Int64
}

type reqKey struct {
	endpoint string
	status   int
}

type dnsKey struct {
	source string
	status string
}

// NewMetrics creates a new Metrics registry.
func NewMetrics() *Metrics {
	return &Metrics{
		requests:      make(map[reqKey]*atomic.Uint64),
		errors:        make(map[string]*atomic.Uint64),
		dnsQueries:    make(map[dnsKey]*atomic.Uint64),
		egressRefresh: make(map[string]*atomic.Uint64),
		configReloads: make(map[string]*atomic.Uint64),
	}
}

func (m *Metrics) IncInflight() {
	if m != nil {
		m.inflight.Add(1)
	}
}

func (m *Metrics) DecInflight() {
	if m != nil {
		m.inflight.Add(-1)
	}
}

func (m *Metrics) AddUpstreamBytes(n int64) {
	if m != nil && n > 0 {
		m.upstreamBytes.Add(uint64(n))
	}
}

func (m *Metrics) SetDNSCacheEntries(n int) {
	if m != nil {
		m.dnsCacheCount.Store(int64(n))
	}
}

func (m *Metrics) RecordRequest(endpoint string, status int) {
	if m == nil {
		return
	}
	k := reqKey{endpoint: endpoint, status: status}
	m.mu.RLock()
	c, ok := m.requests[k]
	m.mu.RUnlock()
	if ok {
		c.Add(1)
		return
	}
	m.mu.Lock()
	if c, ok = m.requests[k]; !ok {
		c = new(atomic.Uint64)
		m.requests[k] = c
	}
	m.mu.Unlock()
	c.Add(1)
}

func (m *Metrics) RecordError(code string) {
	if m == nil {
		return
	}
	m.mu.RLock()
	c, ok := m.errors[code]
	m.mu.RUnlock()
	if ok {
		c.Add(1)
		return
	}
	m.mu.Lock()
	if c, ok = m.errors[code]; !ok {
		c = new(atomic.Uint64)
		m.errors[code] = c
	}
	m.mu.Unlock()
	c.Add(1)
}

func (m *Metrics) RecordDNSQuery(source, status string) {
	if m == nil {
		return
	}
	k := dnsKey{source: source, status: status}
	m.mu.RLock()
	c, ok := m.dnsQueries[k]
	m.mu.RUnlock()
	if ok {
		c.Add(1)
		return
	}
	m.mu.Lock()
	if c, ok = m.dnsQueries[k]; !ok {
		c = new(atomic.Uint64)
		m.dnsQueries[k] = c
	}
	m.mu.Unlock()
	c.Add(1)
}

func (m *Metrics) RecordEgressRefresh(status string) {
	if m == nil {
		return
	}
	m.mu.RLock()
	c, ok := m.egressRefresh[status]
	m.mu.RUnlock()
	if ok {
		c.Add(1)
		return
	}
	m.mu.Lock()
	if c, ok = m.egressRefresh[status]; !ok {
		c = new(atomic.Uint64)
		m.egressRefresh[status] = c
	}
	m.mu.Unlock()
	c.Add(1)
}

func (m *Metrics) RecordConfigReload(status string) {
	if m == nil {
		return
	}
	m.mu.RLock()
	c, ok := m.configReloads[status]
	m.mu.RUnlock()
	if ok {
		c.Add(1)
		return
	}
	m.mu.Lock()
	if c, ok = m.configReloads[status]; !ok {
		c = new(atomic.Uint64)
		m.configReloads[status] = c
	}
	m.mu.Unlock()
	c.Add(1)
}

// ServeHTTP renders metrics in Prometheus text exposition format (0.0.4).
func (m *Metrics) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}

	var b strings.Builder
	info := version.Get()
	b.WriteString("# HELP cfwo_build_info Build metadata for cfworker-online.\n")
	b.WriteString("# TYPE cfwo_build_info gauge\n")
	fmt.Fprintf(&b, "cfwo_build_info{version=%q,commit=%q} 1\n", info.Version, info.Commit)

	b.WriteString("# HELP cfwo_inflight_requests Current number of in-flight gateway requests.\n")
	b.WriteString("# TYPE cfwo_inflight_requests gauge\n")
	fmt.Fprintf(&b, "cfwo_inflight_requests %d\n", m.inflight.Load())

	b.WriteString("# HELP cfwo_upstream_bytes_total Total upstream response bytes streamed to clients.\n")
	b.WriteString("# TYPE cfwo_upstream_bytes_total counter\n")
	fmt.Fprintf(&b, "cfwo_upstream_bytes_total %d\n", m.upstreamBytes.Load())

	b.WriteString("# HELP cfwo_dns_cache_entries Current number of cached DNS entries.\n")
	b.WriteString("# TYPE cfwo_dns_cache_entries gauge\n")
	fmt.Fprintf(&b, "cfwo_dns_cache_entries %d\n", m.dnsCacheCount.Load())

	m.mu.RLock()
	if len(m.requests) > 0 {
		b.WriteString("# HELP cfwo_requests_total Total HTTP requests handled by endpoint and status code.\n")
		b.WriteString("# TYPE cfwo_requests_total counter\n")
		keys := make([]reqKey, 0, len(m.requests))
		for k := range m.requests {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].endpoint != keys[j].endpoint {
				return keys[i].endpoint < keys[j].endpoint
			}
			return keys[i].status < keys[j].status
		})
		for _, k := range keys {
			fmt.Fprintf(&b, "cfwo_requests_total{endpoint=%q,status=%q} %d\n",
				k.endpoint, fmt.Sprintf("%d", k.status), m.requests[k].Load())
		}
	}

	if len(m.errors) > 0 {
		b.WriteString("# HELP cfwo_errors_total Total structured gateway errors by code.\n")
		b.WriteString("# TYPE cfwo_errors_total counter\n")
		codes := make([]string, 0, len(m.errors))
		for k := range m.errors {
			codes = append(codes, k)
		}
		sort.Strings(codes)
		for _, code := range codes {
			fmt.Fprintf(&b, "cfwo_errors_total{code=%q} %d\n", code, m.errors[code].Load())
		}
	}

	if len(m.dnsQueries) > 0 {
		b.WriteString("# HELP cfwo_dns_queries_total Total DNS queries by source and status.\n")
		b.WriteString("# TYPE cfwo_dns_queries_total counter\n")
		keys := make([]dnsKey, 0, len(m.dnsQueries))
		for k := range m.dnsQueries {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].source != keys[j].source {
				return keys[i].source < keys[j].source
			}
			return keys[i].status < keys[j].status
		})
		for _, k := range keys {
			fmt.Fprintf(&b, "cfwo_dns_queries_total{source=%q,status=%q} %d\n",
				k.source, k.status, m.dnsQueries[k].Load())
		}
	}

	if len(m.egressRefresh) > 0 {
		b.WriteString("# HELP cfwo_egress_refresh_total Total egress interface DHCP refresh attempts.\n")
		b.WriteString("# TYPE cfwo_egress_refresh_total counter\n")
		statuses := make([]string, 0, len(m.egressRefresh))
		for k := range m.egressRefresh {
			statuses = append(statuses, k)
		}
		sort.Strings(statuses)
		for _, st := range statuses {
			fmt.Fprintf(&b, "cfwo_egress_refresh_total{status=%q} %d\n", st, m.egressRefresh[st].Load())
		}
	}

	if len(m.configReloads) > 0 {
		b.WriteString("# HELP cfwo_config_reloads_total Total configuration reload attempts.\n")
		b.WriteString("# TYPE cfwo_config_reloads_total counter\n")
		statuses := make([]string, 0, len(m.configReloads))
		for k := range m.configReloads {
			statuses = append(statuses, k)
		}
		sort.Strings(statuses)
		for _, st := range statuses {
			fmt.Fprintf(&b, "cfwo_config_reloads_total{status=%q} %d\n", st, m.configReloads[st].Load())
		}
	}
	m.mu.RUnlock()

	_, _ = w.Write([]byte(b.String()))
}
