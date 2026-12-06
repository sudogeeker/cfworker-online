package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/proxy"

	"github.com/sudogeeker/cfworker-online/internal/observability"
)

// ErrBindFailed indicates outbound traffic could not be bound to the configured
// network interface or source IP.
var ErrBindFailed = errors.New("egress interface bind failed")

// InterfaceInfo describes a host network interface for CLI and /v1/interfaces output.
type InterfaceInfo struct {
	Index  int      `json:"index"`
	Name   string   `json:"name"`
	Status string   `json:"status"`
	Flags  []string `json:"flags"`
	MAC    string   `json:"mac,omitempty"`
	IPv4   []string `json:"ipv4"`
	IPv6   []string `json:"ipv6"`
}

// ListInterfaces enumerates all OS network interfaces and their active IP addresses.
func ListInterfaces() ([]InterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list network interfaces: %w", err)
	}
	out := make([]InterfaceInfo, 0, len(ifaces))
	for _, iface := range ifaces {
		info := InterfaceInfo{
			Index:  iface.Index,
			Name:   iface.Name,
			Status: "down",
			Flags:  formatFlags(iface.Flags),
			MAC:    iface.HardwareAddr.String(),
			IPv4:   []string{},
			IPv6:   []string{},
		}
		if iface.Flags&net.FlagUp != 0 {
			info.Status = "up"
		}
		addrs, err := iface.Addrs()
		if err == nil {
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP == nil {
					continue
				}
				addr, ok := netip.AddrFromSlice(ipNet.IP)
				if !ok {
					continue
				}
				addr = addr.Unmap()
				if addr.Is4() {
					info.IPv4 = append(info.IPv4, ipNet.String())
				} else if addr.Is6() {
					info.IPv6 = append(info.IPv6, ipNet.String())
				}
			}
		}
		sort.Strings(info.IPv4)
		sort.Strings(info.IPv6)
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out, nil
}

func formatFlags(f net.Flags) []string {
	var flags []string
	if f&net.FlagUp != 0 {
		flags = append(flags, "up")
	}
	if f&net.FlagBroadcast != 0 {
		flags = append(flags, "broadcast")
	}
	if f&net.FlagLoopback != 0 {
		flags = append(flags, "loopback")
	}
	if f&net.FlagPointToPoint != 0 {
		flags = append(flags, "pointtopoint")
	}
	if f&net.FlagMulticast != 0 {
		flags = append(flags, "multicast")
	}
	if f&net.FlagRunning != 0 {
		flags = append(flags, "running")
	}
	return flags
}

// BinderConfig configures how outbound sockets are bound to a host NIC or IP.
type BinderConfig struct {
	Interface           string
	SourceIP            string
	IPFamily            string // "ipv4" | "ipv6" | "dual"
	StrictBind          bool
	DHCPRefreshInterval time.Duration
	ConnectTimeout      time.Duration
	UpstreamProxy       string
}

// Binder maintains resolved egress interface state and produces NIC-bound dials.
type Binder struct {
	cfg     BinderConfig
	logger  *slog.Logger
	metrics *observability.Metrics

	proxyURL *url.URL

	mu         sync.RWMutex
	mode       string // "interface" | "source_ip" | "default"
	ifaceName  string
	ifaceIndex int
	ipv4       netip.Addr
	ipv6       netip.Addr

	warnedFallback atomic.Bool
}

// NewBinder resolves the initial interface / source IP and prepares a NIC-bound dialer.
func NewBinder(cfg BinderConfig, logger *slog.Logger, metrics *observability.Metrics) (*Binder, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.IPFamily == "" {
		cfg.IPFamily = "ipv4"
	}
	cfg.IPFamily = strings.ToLower(strings.TrimSpace(cfg.IPFamily))
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 10 * time.Second
	}
	if cfg.DHCPRefreshInterval <= 0 {
		cfg.DHCPRefreshInterval = 30 * time.Second
	}

	b := &Binder{
		cfg:     cfg,
		logger:  logger,
		metrics: metrics,
	}

	if strings.TrimSpace(cfg.UpstreamProxy) != "" {
		pu, err := url.Parse(strings.TrimSpace(cfg.UpstreamProxy))
		if err != nil {
			return nil, fmt.Errorf("parse upstream_proxy: %w", err)
		}
		b.proxyURL = pu
	}

	switch {
	case strings.TrimSpace(cfg.Interface) != "":
		b.mode = "interface"
		b.ifaceName = strings.TrimSpace(cfg.Interface)
	case strings.TrimSpace(cfg.SourceIP) != "":
		b.mode = "source_ip"
	default:
		if cfg.StrictBind {
			return nil, fmt.Errorf("%w: strict_bind is enabled but no interface or source_ip configured", ErrBindFailed)
		}
		b.mode = "default"
	}

	if err := b.Refresh(); err != nil {
		return nil, err
	}
	return b, nil
}

// Refresh re-inspects the OS network interface to pick up DHCP renewals.
func (b *Binder) Refresh() error {
	switch b.mode {
	case "default":
		return nil

	case "source_ip":
		addr, err := netip.ParseAddr(strings.TrimSpace(b.cfg.SourceIP))
		if err != nil {
			b.metrics.RecordEgressRefresh("error")
			return fmt.Errorf("%w: invalid source_ip %q: %v", ErrBindFailed, b.cfg.SourceIP, err)
		}
		addr = addr.Unmap()
		ifaceName, ifaceIdx := findInterfaceByIP(addr)

		b.mu.Lock()
		b.ifaceName = ifaceName
		b.ifaceIndex = ifaceIdx
		if addr.Is4() {
			b.ipv4 = addr
			b.ipv6 = netip.Addr{}
		} else {
			b.ipv6 = addr
			b.ipv4 = netip.Addr{}
		}
		b.mu.Unlock()
		b.metrics.RecordEgressRefresh("ok")
		return nil

	case "interface":
		iface, err := net.InterfaceByName(b.cfg.Interface)
		if err != nil {
			b.metrics.RecordEgressRefresh("error")
			return fmt.Errorf("%w: interface %q not found: %v", ErrBindFailed, b.cfg.Interface, err)
		}
		if iface.Flags&net.FlagUp == 0 {
			b.metrics.RecordEgressRefresh("error")
			return fmt.Errorf("%w: interface %q is down", ErrBindFailed, iface.Name)
		}
		if iface.Flags&net.FlagLoopback != 0 {
			b.metrics.RecordEgressRefresh("error")
			return fmt.Errorf("%w: interface %q is a loopback interface", ErrBindFailed, iface.Name)
		}

		ipv4, ipv6, err := selectInterfaceAddrs(iface)
		if err != nil {
			b.metrics.RecordEgressRefresh("error")
			return fmt.Errorf("%w: inspect interface %q addresses: %v", ErrBindFailed, iface.Name, err)
		}

		switch b.cfg.IPFamily {
		case "ipv4":
			if !ipv4.IsValid() {
				b.metrics.RecordEgressRefresh("error")
				return fmt.Errorf("%w: interface %q has no active IPv4 address", ErrBindFailed, iface.Name)
			}
		case "ipv6":
			if !ipv6.IsValid() {
				b.metrics.RecordEgressRefresh("error")
				return fmt.Errorf("%w: interface %q has no active IPv6 address", ErrBindFailed, iface.Name)
			}
		case "dual":
			if !ipv4.IsValid() && !ipv6.IsValid() {
				b.metrics.RecordEgressRefresh("error")
				return fmt.Errorf("%w: interface %q has no active IPv4 or IPv6 address", ErrBindFailed, iface.Name)
			}
		}

		b.mu.Lock()
		prev4, prev6 := b.ipv4, b.ipv6
		b.ifaceName = iface.Name
		b.ifaceIndex = iface.Index
		b.ipv4 = ipv4
		b.ipv6 = ipv6
		b.mu.Unlock()

		if prev4.IsValid() && prev4 != ipv4 {
			b.logger.Info("egress IPv4 updated after DHCP refresh", "interface", iface.Name, "old_ip", prev4.String(), "new_ip", ipv4.String())
		}
		if prev6.IsValid() && prev6 != ipv6 {
			b.logger.Info("egress IPv6 updated after DHCP refresh", "interface", iface.Name, "old_ip", prev6.String(), "new_ip", ipv6.String())
		}
		b.metrics.RecordEgressRefresh("ok")
		return nil
	}
	return nil
}

// StartDHCPWatcher runs a lightweight background loop refreshing the interface
// IP address to survive DHCP renewals.
func (b *Binder) StartDHCPWatcher(ctx context.Context) {
	if b.mode != "interface" {
		return
	}
	ticker := time.NewTicker(b.cfg.DHCPRefreshInterval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := b.Refresh(); err != nil {
					b.logger.Warn("egress DHCP refresh failed", "interface", b.cfg.Interface, "error", err)
				}
			}
		}
	}()
}

// ProbeBind verifies OS-level socket binding capability at startup or during `check`.
func (b *Binder) ProbeBind() error {
	b.mu.RLock()
	mode := b.mode
	ifaceName := b.ifaceName
	ifaceIdx := b.ifaceIndex
	ipv4 := b.ipv4
	ipv6 := b.ipv6
	b.mu.RUnlock()

	if mode == "default" || ifaceName == "" {
		return nil
	}

	network := "udp4"
	if !ipv4.IsValid() && ipv6.IsValid() {
		network = "udp6"
	}
	if b.cfg.IPFamily == "ipv6" && ipv6.IsValid() {
		network = "udp6"
	}
	return probePlatformBind(network, ifaceName, ifaceIdx, b.cfg.StrictBind, func(err error) {
		if b.warnedFallback.CompareAndSwap(false, true) {
			b.logger.Warn("OS-level interface binding unavailable; falling back to LocalAddr pinning",
				"interface", ifaceName, "error", err)
		}
	})
}

// IPFamily returns the configured egress IP family ("ipv4", "ipv6", or "dual").
func (b *Binder) IPFamily() string {
	return b.cfg.IPFamily
}

// HasUpstreamProxy reports whether outbound target requests use an upstream proxy.
func (b *Binder) HasUpstreamProxy() bool {
	return b.proxyURL != nil
}

// Label returns a human-readable identifier for diagnostic headers and /healthz.
func (b *Binder) Label() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.ifaceName != "" {
		return b.ifaceName
	}
	if b.mode == "source_ip" {
		if b.ipv4.IsValid() {
			return b.ipv4.String()
		}
		if b.ipv6.IsValid() {
			return b.ipv6.String()
		}
	}
	return "default"
}

// ActiveIP returns the currently bound primary IP address (if any).
func (b *Binder) ActiveIP() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	switch b.cfg.IPFamily {
	case "ipv6":
		if b.ipv6.IsValid() {
			return b.ipv6.String()
		}
	default:
		if b.ipv4.IsValid() {
			return b.ipv4.String()
		}
		if b.ipv6.IsValid() {
			return b.ipv6.String()
		}
	}
	return ""
}

// DialContext opens a NIC-bound TCP or UDP connection directly to addr (typically IP:port).
// On EADDRNOTAVAIL/WSAEADDRNOTAVAIL, it triggers an immediate DHCP refresh and retries once.
func (b *Binder) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := b.dialOnce(ctx, network, addr)
	if err != nil && b.mode == "interface" && isAddrNotAvail(err) {
		b.logger.Warn("dial encountered EADDRNOTAVAIL; refreshing interface IP and retrying",
			"interface", b.cfg.Interface, "error", err)
		if rerr := b.Refresh(); rerr == nil {
			return b.dialOnce(ctx, network, addr)
		}
	}
	return conn, err
}

func (b *Binder) dialOnce(ctx context.Context, network, addr string) (net.Conn, error) {
	b.mu.RLock()
	mode := b.mode
	ifaceName := b.ifaceName
	ifaceIdx := b.ifaceIndex
	localV4 := b.ipv4
	localV6 := b.ipv6
	b.mu.RUnlock()

	targetIsV4, targetIsV6 := detectTargetFamily(addr)
	dialNet := selectDialNetwork(network, b.cfg.IPFamily, targetIsV4, targetIsV6, localV4.IsValid(), localV6.IsValid())

	dialer := &net.Dialer{
		Timeout:   b.cfg.ConnectTimeout,
		KeepAlive: 30 * time.Second,
	}

	if mode != "default" {
		isV6 := strings.HasSuffix(dialNet, "6")
		var localIP netip.Addr
		if isV6 {
			localIP = localV6
		} else {
			localIP = localV4
		}

		if localIP.IsValid() {
			ip := net.IP(localIP.AsSlice())
			if strings.HasPrefix(dialNet, "udp") {
				dialer.LocalAddr = &net.UDPAddr{IP: ip, Port: 0}
			} else {
				dialer.LocalAddr = &net.TCPAddr{IP: ip, Port: 0}
			}
		} else if b.cfg.StrictBind {
			return nil, fmt.Errorf("%w: no bound local IP available for network %s on %s", ErrBindFailed, dialNet, b.Label())
		}

		if ifaceName != "" && ifaceIdx > 0 {
			strict := b.cfg.StrictBind
			dialer.Control = func(ctrlNet, _ string, c syscall.RawConn) error {
				return bindControl(ctrlNet, ifaceName, ifaceIdx, strict, c, func(err error) {
					if b.warnedFallback.CompareAndSwap(false, true) {
						b.logger.Warn("OS-level interface binding failed; falling back to LocalAddr",
							"interface", ifaceName, "error", err)
					}
				})
			}
		}
	}

	conn, err := dialer.DialContext(ctx, dialNet, addr)
	if err != nil {
		if errors.Is(err, ErrBindFailed) {
			return nil, err
		}
		return nil, err
	}
	return conn, nil
}

// DialTargetProxy tunnels a TCP connection to targetHostPort through the
// configured upstream HTTP/HTTPS/SOCKS5 proxy, dialing the proxy itself via
// this Binder's NIC-bound DialContext.
func (b *Binder) DialTargetProxy(ctx context.Context, targetHostPort string) (net.Conn, error) {
	if b.proxyURL == nil {
		return b.DialContext(ctx, "tcp", targetHostPort)
	}

	scheme := strings.ToLower(b.proxyURL.Scheme)
	proxyHost := b.proxyURL.Host
	if _, _, err := net.SplitHostPort(proxyHost); err != nil {
		switch scheme {
		case "https":
			proxyHost = net.JoinHostPort(proxyHost, "443")
		case "http":
			proxyHost = net.JoinHostPort(proxyHost, "80")
		case "socks5", "socks5h":
			proxyHost = net.JoinHostPort(proxyHost, "1080")
		}
	}

	switch scheme {
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if b.proxyURL.User != nil {
			pw, _ := b.proxyURL.User.Password()
			auth = &proxy.Auth{
				User:     b.proxyURL.User.Username(),
				Password: pw,
			}
		}
		d, err := proxy.SOCKS5("tcp", proxyHost, auth, &contextDialerAdapter{ctx: ctx, b: b})
		if err != nil {
			return nil, fmt.Errorf("init socks5 proxy dialer: %w", err)
		}
		if cd, ok := d.(proxy.ContextDialer); ok {
			return cd.DialContext(ctx, "tcp", targetHostPort)
		}
		return d.Dial("tcp", targetHostPort)

	case "http", "https":
		rawConn, err := b.DialContext(ctx, "tcp", proxyHost)
		if err != nil {
			return nil, fmt.Errorf("dial upstream proxy %s: %w", proxyHost, err)
		}
		conn := rawConn
		if scheme == "https" {
			tlsConn := tls.Client(rawConn, &tls.Config{
				ServerName: b.proxyURL.Hostname(),
				MinVersion: tls.VersionTLS12,
			})
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = rawConn.Close()
				return nil, fmt.Errorf("tls handshake with upstream proxy: %w", err)
			}
			conn = tlsConn
		}

		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
			defer func() { _ = conn.SetDeadline(time.Time{}) }()
		}

		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Opaque: targetHostPort},
			Host:   targetHostPort,
			Header: make(http.Header),
		}
		if b.proxyURL.User != nil {
			pw, _ := b.proxyURL.User.Password()
			cred := base64.StdEncoding.EncodeToString([]byte(b.proxyURL.User.Username() + ":" + pw))
			req.Header.Set("Proxy-Authorization", "Basic "+cred)
		}
		if err := req.Write(conn); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("write CONNECT to upstream proxy: %w", err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("read CONNECT response from upstream proxy: %w", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_ = conn.Close()
			return nil, fmt.Errorf("upstream proxy CONNECT rejected with status %d", resp.StatusCode)
		}
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: conn, br: br}, nil
		}
		return conn, nil
	default:
		return nil, fmt.Errorf("unsupported upstream proxy scheme %q", scheme)
	}
}

type contextDialerAdapter struct {
	ctx context.Context
	b   *Binder
}

func (a *contextDialerAdapter) Dial(network, addr string) (net.Conn, error) {
	return a.b.DialContext(a.ctx, network, addr)
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.br.Read(p)
}

func detectTargetFamily(addr string) (isV4, isV6 bool) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false, false
	}
	ip = ip.Unmap()
	return ip.Is4(), ip.Is6()
}

func selectDialNetwork(network, ipFamily string, targetIsV4, targetIsV6, hasV4, hasV6 bool) string {
	base := "tcp"
	if strings.HasPrefix(network, "udp") {
		base = "udp"
	}
	if strings.HasSuffix(network, "4") {
		return base + "4"
	}
	if strings.HasSuffix(network, "6") {
		return base + "6"
	}
	if targetIsV4 {
		return base + "4"
	}
	if targetIsV6 {
		return base + "6"
	}
	switch ipFamily {
	case "ipv4":
		return base + "4"
	case "ipv6":
		return base + "6"
	default:
		if hasV4 && !hasV6 {
			return base + "4"
		}
		if hasV6 && !hasV4 {
			return base + "6"
		}
		return base
	}
}

func selectInterfaceAddrs(iface *net.Interface) (ipv4, ipv6 netip.Addr, err error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	var fallbackV6 netip.Addr
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if !addr.IsGlobalUnicast() || addr.IsLinkLocalUnicast() || addr.IsLoopback() || addr.IsMulticast() {
			continue
		}
		if addr.Is4() {
			if !ipv4.IsValid() {
				ipv4 = addr
			}
		} else if addr.Is6() {
			// Prefer global routable IPv6 over ULA (fc00::/7) when both exist.
			if !addr.IsPrivate() && !ipv6.IsValid() {
				ipv6 = addr
			} else if !fallbackV6.IsValid() {
				fallbackV6 = addr
			}
		}
	}
	if !ipv6.IsValid() {
		ipv6 = fallbackV6
	}
	return ipv4, ipv6, nil
}

func findInterfaceByIP(target netip.Addr) (string, int) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", 0
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			if addr.Unmap() == target {
				return iface.Name, iface.Index
			}
		}
	}
	return "", 0
}
