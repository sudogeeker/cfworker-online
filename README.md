# cfworker-online

Single-binary, zero-runtime-dependency Go egress gateway for **Cloudflare Workers** over **Cloudflare Tunnel (`cloudflared`)**, featuring:

- **Explicit Egress NIC Binding**: Pin outbound connections to a designated OS network interface (`SO_BINDTODEVICE` on Linux, `IP_BOUND_IF`/`IPV6_BOUND_IF` on macOS, `IP_UNICAST_IF`/`IPV6_UNICAST_IF` on Windows) + `LocalAddr` pinning, `ipv4`/`ipv6`/`dual` selection, and automatic DHCP refresh.
- **Built-In Encrypted DoH (RFC 8484)**: Resolves upstream domains over HTTP/2 + TLS directly to pinned bootstrap IPs (`fail_closed: true`), with dial-time IP pinning against DNS rebinding, `failover`/`fastest` strategies, LRU TTL caching, split-horizon rules, and an optional local `127.0.0.1` UDP/TCP DNS-to-DoH stub.
- **Defense-in-Depth Security**: Loopback-only HTTP/1.1 + h2c listener behind `cloudflared`, optional local Cloudflare Access JWT JWKS verification, constant-time Bearer tokens, replay-protected HMAC-SHA256 signatures (`±60s`), strict host/wildcard/path-pinned allowlists, and per-redirect-hop SSRF IP filtering.
- **Declarative YAML & Hot-Reload**: Clean [config.example.yaml](./config.example.yaml) with `${ENV_VAR}` expansion, strict unknown-field validation (`cfworker-online check`), and `SIGHUP` hot-reload for policies and client credentials.
- **Drop-In StudyLog Compatibility**: Supports canonical `POST /v1/fetch`, backward-compatible `POST /fetch-pdf` (with `%PDF-` magic validation & HTML `citation_pdf_url` extraction) and `POST /fetch-meta`, plus optional `GET /p/{host}/{path}` path reverse-proxy mode.

See [SPEC.md](./SPEC.md) for the complete technical specification, wire protocol, and threat model.

---

## Quickstart (Binary)

### 1. Inspect Local Network Interfaces

```bash
cfworker-online ifaces
```

### 2. Prepare Configuration & Secrets

```bash
cp config.example.yaml config.yaml
export CFWO_BEARER_TOKEN="$(openssl rand -hex 32)"
export CFWO_HMAC_SECRET="$(openssl rand -hex 32)"
```

Edit `egress.interface` in `config.yaml` to match your target NIC (e.g. `eth0`, `en0`, or `Ethernet`).

### 3. Validate Config, NIC Binding, and DoH Upstreams

```bash
cfworker-online check -c config.yaml
```

### 4. Run the Gateway

```bash
cfworker-online run -c config.yaml
```

Hot-reload policies & client tokens on Linux/macOS without dropping connections:

```bash
kill -HUP <pid>
```

---

## Docker & GHCR Deployment

Pre-built multi-architecture distroless images (`linux/amd64`, `linux/arm64`) are published automatically to GitHub Container Registry:

```bash
docker pull ghcr.io/sudogeeker/cfworker-online:latest
```

### Docker Compose (Recommended on Linux Hosts)

```bash
cp config.example.yaml config.yaml
cp .env.example .env
# Edit config.yaml (egress.interface) and .env (secrets)

# Start gateway only (uses network_mode: host + CAP_NET_RAW for deterministic NIC binding)
docker compose up -d

# Or start gateway + cloudflared tunnel sidecar together
docker compose --profile tunnel up -d
```

### Standalone Docker Build

```bash
docker build -t cfworker-online:local .
docker run --rm --network host --cap-drop ALL --cap-add NET_RAW \
  --read-only --security-opt no-new-privileges:true \
  --env-file .env \
  -v "$(pwd)/config.yaml:/etc/cfworker-online/config.yaml:ro" \
  cfworker-online:local
```

> **Note on Linux Capabilities**: `network_mode: host` exposes the host's physical network interfaces to `cfworker-online` while binding the HTTP listener strictly to `127.0.0.1:8788`. `CAP_NET_RAW` is the minimum capability required by `SO_BINDTODEVICE` when `egress.strict_bind: true`.

---

## CLI Reference

```text
cfworker-online run         -c config.yaml        # Start gateway (and optional local DoH stub)
cfworker-online check       -c config.yaml        # Validate YAML, verify NIC, probe DoH upstreams
cfworker-online ifaces      [--json]              # List host interfaces, indices, and IPv4/IPv6
cfworker-online healthcheck [--url <healthz_url>] # Liveness check (used by Docker HEALTHCHECK)
cfworker-online version                           # Show version, commit, build date, and platform
```

---

## Automated Releases (GoReleaser v2 + GitHub Actions)

This repository includes automated CI and release workflows:

- **CI ([.github/workflows/ci.yml](./.github/workflows/ci.yml))**: Runs `gofmt`, `go vet`, `go test -race`, cross-platform build + `< 15 MiB` binary size verification (`linux/amd64`, `linux/arm64`, `windows/amd64`, `darwin/arm64`), standalone Docker build smoke test, and `goreleaser check` + snapshot build.
- **Release & GHCR ([.github/workflows/release.yml](./.github/workflows/release.yml))**: Triggered automatically when pushing a version tag (`v*`):
  1. Compiles static (`CGO_ENABLED=0`) binaries for Linux, macOS, and Windows (`amd64` + `arm64`) with SHA-256 `checksums.txt`.
  2. Creates a GitHub Release with auto-generated categorized release notes.
  3. Builds and pushes multi-arch (`linux/amd64`, `linux/arm64`) distroless container images to `ghcr.io/<owner>/cfworker-online` via GoReleaser v2 `dockers_v2`.

To cut a new release:

```bash
git tag -a v1.0.0 -m "Release v1.0.0"
git push origin v1.0.0
```

---

## Repository Layout

```text
cfworker-online/
├── .github/workflows/
│   ├── ci.yml                 # Test, race, cross-build size guard, Docker & GoReleaser check
│   └── release.yml            # Tag v* -> GoReleaser v2 -> GitHub Release + GHCR multi-arch
├── .goreleaser.yaml           # GoReleaser v2 configuration (archives + dockers_v2)
├── Dockerfile                 # Multi-stage standalone distroless build
├── Dockerfile.goreleaser      # Minimal distroless runtime image for GoReleaser dockers_v2
├── docker-compose.yml         # Production Compose stack (+ optional cloudflared sidecar)
├── Makefile                   # Local build, test, lint, docker, and snapshot helpers
├── SPEC.md                    # Full technical specification
├── config.example.yaml        # Annotated production YAML template
├── cloudflared.example.yaml   # Matching Cloudflare Tunnel ingress config
├── cmd/cfworker-online/       # CLI entry point (run / check / ifaces / healthcheck / version)
└── internal/
    ├── auth/                  # Bearer, HMAC-SHA256 replay cache, rate limiter, CF Access JWT
    ├── config/                # YAML loader, ${ENV} expansion, strict validation, SIGHUP reload
    ├── dns/                   # RFC 8484 DoH client, bootstrap pinning, LRU cache, local stub
    ├── egress/                # Cross-platform NIC binding (linux/darwin/windows) + DHCP watcher
    ├── gateway/               # HTTP/1.1 + h2c server, /v1/fetch, /fetch-pdf, /p/{host}, redirects
    ├── observability/         # Structured slog logger, secret scrubbing, Prometheus /metrics
    ├── security/              # Allowlist/wildcard/path-pinning matcher & SSRF CIDR validator
    └── version/               # Build metadata injected via -ldflags
```

## License

[MIT](./LICENSE)
