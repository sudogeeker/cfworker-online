package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/sudogeeker/cfworker-online/internal/auth"
	"github.com/sudogeeker/cfworker-online/internal/config"
	"github.com/sudogeeker/cfworker-online/internal/dns"
	"github.com/sudogeeker/cfworker-online/internal/egress"
	"github.com/sudogeeker/cfworker-online/internal/gateway"
	"github.com/sudogeeker/cfworker-online/internal/observability"
	"github.com/sudogeeker/cfworker-online/internal/security"
	"github.com/sudogeeker/cfworker-online/internal/version"
)

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "run":
		return cmdRun(args[1:], stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdout, stderr)
	case "ifaces":
		return cmdIfaces(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		_, _ = fmt.Fprintln(stdout, version.Get().String())
		return 0
	case "healthcheck":
		return cmdHealthcheck(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintf(w, `cfworker-online - Single-binary egress gateway for Cloudflare Workers

Usage:
  cfworker-online <command> [flags]

Commands:
  run         -c <config.yaml>   Start gateway server (and optional local DoH stub)
  check       -c <config.yaml>   Validate YAML, verify egress NIC, and probe DoH upstreams
  ifaces      [--json]           List local network interfaces, indices, and IPv4/IPv6 addresses
  healthcheck [--url <url>]      Check liveness of a running gateway (for container HEALTHCHECK)
  version                        Print binary version and build metadata
`)
}

func cmdRun(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("c", "config.yaml", "Path to YAML configuration file")
	fs.StringVar(configPath, "config", "config.yaml", "Path to YAML configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "configuration error: %v\n", err)
		return 1
	}

	logger, levelVar, err := observability.NewLogger(cfg.Server.LogLevel, cfg.Server.LogFormat, stdout)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "logger initialization error: %v\n", err)
		return 1
	}
	metrics := observability.NewMetrics()

	targetBinder, dohBinder, err := buildBinders(cfg, logger, metrics)
	if err != nil {
		logger.Error("failed to initialize egress NIC binder", "error", err)
		return 1
	}
	if err := targetBinder.ProbeBind(); err != nil {
		logger.Error("egress socket bind probe failed", "error", err)
		return 1
	}

	resolver, err := dns.NewResolver(cfg.DNS, dohBinder.DialContext, logger, metrics)
	if err != nil {
		logger.Error("failed to initialize DoH resolver", "error", err)
		return 1
	}

	// Build a DoH-backed HTTP client for Cloudflare Access JWKS fetching so even
	// JWKS lookups never touch host UDP/53.
	jwksClient := buildDoHHTTPClient(resolver, dohBinder)
	authenticator := auth.NewAuthenticator(cfg, jwksClient)
	fetcher := gateway.NewFetcher(cfg, resolver, targetBinder, logger, metrics)
	srv := gateway.NewServer(cfg, authenticator, fetcher, targetBinder, resolver, logger, metrics)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Start DHCP refresh watchers for NIC-bound egress.
	targetBinder.StartDHCPWatcher(ctx)
	if dohBinder != targetBinder {
		dohBinder.StartDHCPWatcher(ctx)
	}

	// Start SIGHUP hot-reload watcher (policies, client tokens, log level).
	cfgMgr := config.NewManager(*configPath, cfg)
	cfgMgr.OnReload(func(next *config.Config) error {
		lvl, err := observability.ParseLevel(next.Server.LogLevel)
		if err != nil {
			return err
		}
		levelVar.Set(lvl)
		srv.ApplyReload(next)
		return nil
	})
	go cfgMgr.WatchReload(ctx, logger, func(ok bool) {
		if ok {
			metrics.RecordConfigReload("ok")
		} else {
			metrics.RecordConfigReload("error")
		}
	})

	// Optional local 127.0.0.1 DNS-to-DoH stub listener.
	var stub *dns.LocalStub
	if cfg.DNS.LocalStub.Enabled {
		stub, err = dns.NewLocalStub(cfg.DNS.LocalStub, resolver, logger)
		if err != nil {
			logger.Error("failed to create local DNS stub", "error", err)
			return 1
		}
		if err := stub.Start(ctx); err != nil {
			logger.Error("failed to start local DNS stub", "error", err)
			return 1
		}
	}

	// Optional separate loopback Prometheus metrics server.
	var metricsSrv *http.Server
	if cfg.Observability.Metrics.Enabled && cfg.Observability.Metrics.Listen != "" {
		mmux := http.NewServeMux()
		mmux.Handle(cfg.Observability.Metrics.Path, metrics)
		metricsSrv = &http.Server{
			Addr:              cfg.Observability.Metrics.Listen,
			Handler:           mmux,
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			logger.Info("metrics server listening", "addr", cfg.Observability.Metrics.Listen, "path", cfg.Observability.Metrics.Path)
			if err := metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("metrics server error", "error", err)
			}
		}()
	}

	httpSrv := srv.HTTPServer()
	ln, err := net.Listen("tcp", httpSrv.Addr)
	if err != nil {
		logger.Error("failed to bind gateway listener", "addr", httpSrv.Addr, "error", err)
		return 1
	}

	info := version.Get()
	logger.Info("cfworker-online gateway started",
		"version", info.Version,
		"listen", ln.Addr().String(),
		"egress", targetBinder.Label(),
		"egress_ip", targetBinder.ActiveIP(),
		"ip_family", cfg.Egress.IPFamily,
		"doh_strategy", cfg.DNS.Strategy,
		"doh_fail_closed", cfg.DNS.FailClosed,
		"path_proxy", cfg.Server.EnablePathProxy,
		"studylog_compat", cfg.Server.EnableStudyLogCompat,
	)

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received; draining active requests")
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("gateway HTTP server exited unexpectedly", "error", err)
			return 1
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_ = httpSrv.Shutdown(shutdownCtx)
	if metricsSrv != nil {
		_ = metricsSrv.Shutdown(shutdownCtx)
	}
	if stub != nil {
		_ = stub.Close()
	}
	logger.Info("cfworker-online stopped cleanly")
	return 0
}

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("c", "config.yaml", "Path to YAML configuration file")
	fs.StringVar(configPath, "config", "config.yaml", "Path to YAML configuration file")
	skipNetwork := fs.Bool("skip-network", false, "Skip live DoH network probes (validate YAML and local NIC only)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "[FAIL] config validation: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "[ OK ] config schema valid (%d client(s), %d allowed host(s), %d path-pinned host(s))\n",
		len(cfg.Auth.Clients), len(cfg.Security.AllowedHosts), len(cfg.Security.PathPinnedHosts))

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	targetBinder, dohBinder, err := buildBinders(cfg, logger, nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "[FAIL] egress interface resolution: %v\n", err)
		return 1
	}
	if err := targetBinder.ProbeBind(); err != nil {
		_, _ = fmt.Fprintf(stderr, "[FAIL] egress socket bind probe: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "[ OK ] egress bound: label=%s ip=%s family=%s strict_bind=%t\n",
		targetBinder.Label(), targetBinder.ActiveIP(), cfg.Egress.IPFamily, cfg.Egress.StrictBind)

	if *skipNetwork {
		_, _ = fmt.Fprintln(stdout, "[SKIP] DoH upstream probe skipped (--skip-network)")
		return 0
	}

	resolver, err := dns.NewResolver(cfg.DNS, dohBinder.DialContext, logger, nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "[FAIL] DoH resolver init: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	probes := resolver.ProbeUpstreams(ctx, "cloudflare.com")
	okCount := 0
	for _, p := range probes {
		if p.OK {
			okCount++
			_, _ = fmt.Fprintf(stdout, "[ OK ] DoH upstream %-12s (%s) -> %s (%s)\n",
				p.Name, p.URL, strings.Join(p.Addrs, ","), p.Latency.Round(time.Millisecond))
		} else {
			_, _ = fmt.Fprintf(stderr, "[WARN] DoH upstream %-12s (%s) failed: %s\n", p.Name, p.URL, p.Error)
		}
	}
	if okCount == 0 {
		_, _ = fmt.Fprintln(stderr, "[FAIL] all configured DoH upstreams failed")
		return 1
	}

	_, _ = fmt.Fprintf(stdout, "[ OK ] all checks passed (%d/%d DoH upstreams healthy)\n", okCount, len(probes))
	return 0
}

func cmdIfaces(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ifaces", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "Output interfaces as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	ifaces, err := egress.ListInterfaces()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error listing interfaces: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(ifaces)
		return 0
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "INDEX\tNAME\tSTATUS\tIPV4\tIPV6")
	for _, iface := range ifaces {
		v4 := strings.Join(iface.IPv4, ", ")
		if v4 == "" {
			v4 = "-"
		}
		v6 := strings.Join(iface.IPv6, ", ")
		if v6 == "" {
			v6 = "-"
		}
		_, _ = fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n", iface.Index, iface.Name, iface.Status, v4, v6)
	}
	_ = tw.Flush()
	return 0
}

func cmdHealthcheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	targetURL := fs.String("url", "http://127.0.0.1:8788/healthz", "Healthz endpoint URL")
	timeout := fs.Duration("timeout", 3*time.Second, "Request timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	client := &http.Client{Timeout: *timeout}
	resp, err := client.Get(*targetURL)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "healthcheck failed: %v\n", err)
		return 1
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		_, _ = fmt.Fprintf(stderr, "healthcheck returned HTTP %d\n", resp.StatusCode)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "ok")
	return 0
}

func buildBinders(cfg *config.Config, logger *slog.Logger, metrics *observability.Metrics) (target *egress.Binder, doh *egress.Binder, err error) {
	target, err = egress.NewBinder(egress.BinderConfig{
		Interface:           cfg.Egress.Interface,
		SourceIP:            cfg.Egress.SourceIP,
		IPFamily:            cfg.Egress.IPFamily,
		StrictBind:          cfg.Egress.StrictBind,
		DHCPRefreshInterval: cfg.Egress.DHCPRefreshInterval.Duration,
		ConnectTimeout:      cfg.Egress.ConnectTimeout.Duration,
		UpstreamProxy:       cfg.Egress.UpstreamProxy,
	}, logger, metrics)
	if err != nil {
		return nil, nil, err
	}

	dohIface := strings.TrimSpace(cfg.DNS.EgressInterface)
	switch strings.ToLower(dohIface) {
	case "", "inherit":
		return target, target, nil
	case "default":
		doh, err = egress.NewBinder(egress.BinderConfig{
			IPFamily:       cfg.Egress.IPFamily,
			StrictBind:     false,
			ConnectTimeout: cfg.Egress.ConnectTimeout.Duration,
		}, logger, metrics)
		if err != nil {
			return nil, nil, fmt.Errorf("init default DoH binder: %w", err)
		}
		return target, doh, nil
	default:
		doh, err = egress.NewBinder(egress.BinderConfig{
			Interface:           dohIface,
			IPFamily:            cfg.Egress.IPFamily,
			StrictBind:          cfg.Egress.StrictBind,
			DHCPRefreshInterval: cfg.Egress.DHCPRefreshInterval.Duration,
			ConnectTimeout:      cfg.Egress.ConnectTimeout.Duration,
		}, logger, metrics)
		if err != nil {
			return nil, nil, fmt.Errorf("init DoH binder for interface %q: %w", dohIface, err)
		}
		return target, doh, nil
	}
}

func buildDoHHTTPClient(resolver *dns.Resolver, binder *egress.Binder) *http.Client {
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			res, err := resolver.LookupIP(ctx, host, binder.IPFamily())
			if err != nil {
				return nil, err
			}
			if err := security.ValidatePublicIPs(res.Addrs); err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range res.Addrs {
				conn, err := binder.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
	}
}
