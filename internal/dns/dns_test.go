package dns

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/sudogeeker/cfworker-online/internal/config"
)

func buildTestDNSResponse(query []byte, ip4 [4]byte, ttl uint32) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		return nil, err
	}
	q, err := p.Question()
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(make([]byte, 0, 256), dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		RecursionDesired:   hdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	if err := b.StartAnswers(); err != nil {
		return nil, err
	}
	if q.Type == dnsmessage.TypeA {
		if err := b.AResource(dnsmessage.ResourceHeader{
			Name:  q.Name,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
			TTL:   ttl,
		}, dnsmessage.AResource{A: ip4}); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

func TestDoHResolverFailoverCacheAndBootstrap(t *testing.T) {
	var primaryCalls, secondaryCalls atomic.Int32

	srv1 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		primaryCalls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv1.Close()

	srv2 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		secondaryCalls.Add(1)
		q, _ := io.ReadAll(r.Body)
		resp, err := buildTestDNSResponse(q, [4]byte{93, 184, 216, 34}, 10)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer srv2.Close()

	roots := x509.NewCertPool()
	roots.AddCert(srv1.Certificate())
	roots.AddCert(srv2.Certificate())
	_, p1, _ := net.SplitHostPort(srv1.Listener.Addr().String())
	_, p2, _ := net.SplitHostPort(srv2.Listener.Addr().String())

	cfg := config.DNSConfig{
		Mode:       "doh",
		Strategy:   "failover",
		FailClosed: true,
		Cache: config.DNSCacheConfig{
			MinTTL:     config.Duration{Duration: 60 * time.Second},
			MaxTTL:     config.Duration{Duration: 300 * time.Second},
			MaxEntries: 128,
		},
		DoHUpstreams: []config.DoHUpstreamConfig{
			{
				Name:         "primary",
				URL:          "https://example.com:" + p1 + "/dns-query",
				BootstrapIPs: []string{"127.0.0.1"},
				Timeout:      config.Duration{Duration: 2 * time.Second},
			},
			{
				Name:         "secondary",
				URL:          "https://example.com:" + p2 + "/dns-query",
				BootstrapIPs: []string{"127.0.0.1"},
				Timeout:      config.Duration{Duration: 2 * time.Second},
			},
		},
	}

	resolver, err := NewResolver(cfg, nil, nil, nil, WithTLSConfigMutator(func(tc *tls.Config) {
		tc.RootCAs = roots
	}))
	if err != nil {
		t.Fatalf("NewResolver failed: %v", err)
	}

	res, err := resolver.LookupIP(context.Background(), "arxiv.org", "ipv4")
	if err != nil {
		t.Fatalf("LookupIP failed: %v", err)
	}
	if primaryCalls.Load() != 1 {
		t.Fatalf("expected primary upstream to be attempted once, got %d", primaryCalls.Load())
	}
	if res.Source != "doh:secondary" {
		t.Fatalf("expected failover to doh:secondary, got %q", res.Source)
	}
	if len(res.Addrs) != 1 || res.Addrs[0] != netip.MustParseAddr("93.184.216.34") {
		t.Fatalf("unexpected resolved IPs: %v", res.Addrs)
	}
	if res.TTL < 60*time.Second {
		t.Fatalf("expected TTL clamped to >= 60s, got %s", res.TTL)
	}

	// Second call must hit cache without calling either DoH upstream again.
	callsBefore := secondaryCalls.Load()
	res2, err := resolver.LookupIP(context.Background(), "arxiv.org", "ipv4")
	if err != nil {
		t.Fatalf("cached LookupIP failed: %v", err)
	}
	if res2.Source != "cache" {
		t.Fatalf("expected cache hit, got source %q", res2.Source)
	}
	if secondaryCalls.Load() != callsBefore {
		t.Fatal("DoH upstream was called despite valid cache entry")
	}
}

func TestDoHResolverFastestAndFailClosed(t *testing.T) {
	slowSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		q, _ := io.ReadAll(r.Body)
		resp, _ := buildTestDNSResponse(q, [4]byte{1, 2, 3, 4}, 120)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer slowSrv.Close()

	fastSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		resp, _ := buildTestDNSResponse(q, [4]byte{93, 184, 216, 34}, 120)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer fastSrv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(slowSrv.Certificate())
	roots.AddCert(fastSrv.Certificate())
	_, pSlow, _ := net.SplitHostPort(slowSrv.Listener.Addr().String())
	_, pFast, _ := net.SplitHostPort(fastSrv.Listener.Addr().String())

	cfg := config.DNSConfig{
		Mode:       "doh",
		Strategy:   "fastest",
		FailClosed: true,
		Cache:      config.DNSCacheConfig{MinTTL: config.Duration{Duration: 30 * time.Second}, MaxTTL: config.Duration{Duration: 300 * time.Second}, MaxEntries: 64},
		DoHUpstreams: []config.DoHUpstreamConfig{
			{Name: "slow", URL: "https://example.com:" + pSlow + "/dns-query", BootstrapIPs: []string{"127.0.0.1"}, Timeout: config.Duration{Duration: 2 * time.Second}},
			{Name: "fast", URL: "https://example.com:" + pFast + "/dns-query", BootstrapIPs: []string{"127.0.0.1"}, Timeout: config.Duration{Duration: 2 * time.Second}},
		},
	}

	resolver, err := NewResolver(cfg, nil, nil, nil, WithTLSConfigMutator(func(tc *tls.Config) {
		tc.RootCAs = roots
	}))
	if err != nil {
		t.Fatal(err)
	}

	res, err := resolver.LookupIP(context.Background(), "ieee.org", "ipv4")
	if err != nil {
		t.Fatalf("fastest LookupIP failed: %v", err)
	}
	if res.Source != "doh:fast" {
		t.Fatalf("expected fastest upstream doh:fast, got %q", res.Source)
	}

	// Test fail_closed when all upstreams fail.
	brokenSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer brokenSrv.Close()
	roots2 := x509.NewCertPool()
	roots2.AddCert(brokenSrv.Certificate())
	_, pBroken, _ := net.SplitHostPort(brokenSrv.Listener.Addr().String())
	cfg.DoHUpstreams = []config.DoHUpstreamConfig{
		{Name: "broken", URL: "https://example.com:" + pBroken + "/dns-query", BootstrapIPs: []string{"127.0.0.1"}, Timeout: config.Duration{Duration: 1 * time.Second}},
	}
	rFail, err := NewResolver(cfg, nil, nil, nil, WithTLSConfigMutator(func(tc *tls.Config) {
		tc.RootCAs = roots2
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rFail.LookupIP(context.Background(), "localhost.invalid", "ipv4"); !errors.Is(err, ErrDoHFailed) {
		t.Fatalf("expected ErrDoHFailed under fail_closed=true, got %v", err)
	}
}

func TestLocalStubUDPAndTCP(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		resp, _ := buildTestDNSResponse(q, [4]byte{128, 84, 21, 199}, 180)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	cfg := config.DNSConfig{
		Mode:       "doh",
		Strategy:   "failover",
		FailClosed: true,
		Cache:      config.DNSCacheConfig{MinTTL: config.Duration{Duration: 60 * time.Second}, MaxTTL: config.Duration{Duration: 300 * time.Second}, MaxEntries: 64},
		DoHUpstreams: []config.DoHUpstreamConfig{
			{Name: "mock", URL: "https://example.com:" + port + "/dns-query", BootstrapIPs: []string{"127.0.0.1"}, Timeout: config.Duration{Duration: 2 * time.Second}},
		},
	}

	resolver, err := NewResolver(cfg, nil, nil, nil, WithTLSConfigMutator(func(tc *tls.Config) {
		tc.RootCAs = roots
	}))
	if err != nil {
		t.Fatal(err)
	}

	// Verify non-loopback refusal.
	if _, err := NewLocalStub(config.LocalStubConfig{Enabled: true, ListenUDP: "0.0.0.0:5353"}, resolver, nil); err == nil {
		t.Fatal("expected NewLocalStub to refuse non-loopback address")
	}

	stub, err := NewLocalStub(config.LocalStubConfig{
		Enabled:   true,
		ListenUDP: "127.0.0.1:0",
		ListenTCP: "127.0.0.1:0",
	}, resolver, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := stub.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stub.Close() }()

	query, err := buildDNSQuery("arxiv.org", dnsmessage.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint16(query[:2], 0x4242)

	// Query over UDP.
	uconn, err := net.DialTimeout("udp", stub.UDPAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = uconn.Close() }()
	_ = uconn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := uconn.Write(query); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := uconn.Read(buf)
	if err != nil {
		t.Fatalf("UDP stub read failed: %v", err)
	}
	if binary.BigEndian.Uint16(buf[:2]) != 0x4242 {
		t.Fatalf("UDP stub did not preserve transaction ID: got 0x%x", binary.BigEndian.Uint16(buf[:2]))
	}
	addrs, _, err := parseIPAnswers(buf[:n], dnsmessage.TypeA)
	if err != nil || len(addrs) != 1 || addrs[0] != netip.MustParseAddr("128.84.21.199") {
		t.Fatalf("unexpected UDP stub answer: addrs=%v err=%v", addrs, err)
	}

	// Query over TCP with a different transaction ID (also tests raw cache ID rewrite).
	binary.BigEndian.PutUint16(query[:2], 0x9999)
	tconn, err := net.DialTimeout("tcp", stub.TCPAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tconn.Close() }()
	_ = tconn.SetDeadline(time.Now().Add(3 * time.Second))
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(query)))
	_, _ = tconn.Write(lenBuf[:])
	_, _ = tconn.Write(query)
	if _, err := io.ReadFull(tconn, lenBuf[:]); err != nil {
		t.Fatalf("TCP stub length read failed: %v", err)
	}
	resp := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(tconn, resp); err != nil {
		t.Fatalf("TCP stub payload read failed: %v", err)
	}
	if binary.BigEndian.Uint16(resp[:2]) != 0x9999 {
		t.Fatalf("TCP stub did not preserve transaction ID: got 0x%x", binary.BigEndian.Uint16(resp[:2]))
	}
}
