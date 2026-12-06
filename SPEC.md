# cfworker-online Technical Specification (v1.0)

> **Purpose**: A single-binary, zero-runtime-dependency Go egress gateway that allows authorized **Cloudflare Workers** to make outbound HTTPS requests through a host's chosen network interface (e.g., campus Ethernet, dual-homed lab server) over **Cloudflare Tunnel (`cloudflared`)**, protected by **Cloudflare Access + Bearer + HMAC-SHA256**, **strict dial-time SSRF isolation**, and **built-in DNS-over-HTTPS (DoH)**.

---

## 1. Goals & Non-Goals

### Goals
1. **Cloudflare Worker Native**: Works with standard Workers `fetch()` over `cloudflared` (L7 HTTPS) without requiring HTTP `CONNECT` forward-proxy support or raw TCP sockets in Workers.
2. **Zero Runtime Bloat**: Compiled single static Go binary (`CGO_ENABLED=0`), `< 15 MB` binary, `< 20 MB` idle RSS, cross-platform (`linux/amd64`, `linux/arm64`, `windows/amd64`, `darwin/arm64`).
3. **Deterministic Egress NIC Selection**: Explicitly bind outbound connections to a designated OS network interface (`egress.interface`) or source IP (`egress.source_ip`) and IP family (`ipv4` / `ipv6` / `dual`), surviving DHCP lease renewals.
4. **Local DNS Security via DoH (RFC 8484)**: Resolve all target hostnames internally over encrypted DoH using bootstrap-IP pinning (never trusting host UDP/53), with fail-closed semantics, dial-time IP pinning against DNS rebinding, and an optional local `127.0.0.1` DNS-to-DoH stub resolver for the host & `cloudflared`.
5. **Defense-in-Depth Access Control**: Loopback-only listener (`127.0.0.1`) behind `cloudflared`, Cloudflare Access Service Token (and optional local JWT JWKS verification), per-client Bearer tokens, HMAC-SHA256 replay-protected signatures (`±60s`), strict host/path allowlists, and per-redirect-hop SSRF IP filtering.
6. **Declarative YAML Configuration**: Single `config.yaml` with `${ENV_VAR}` secret substitution, schema validation CLI (`cfworker-online check`), and `SIGHUP` hot-reload for policies and client tokens.
7. **Drop-In Compatibility with StudyLog**: Exposes both the canonical `/v1/fetch` API and backward-compatible `/fetch-pdf` / `/fetch-meta` endpoints used by StudyLog's Tier-6 Scholar Relay.

### Non-Goals
- Not a generic SOCKS5 / HTTP `CONNECT` / VLESS arbitrary TCP tunnel.
- Not a headless browser or CAPTCHA/anti-bot bypass tool.
- Never listens on `0.0.0.0` by default or serves unauthenticated traffic.

---

## 2. System Architecture

```mermaid
flowchart LR
  W["Cloudflare Worker\n(e.g. StudyLog)"] -->|"1. HTTPS TLS 1.3\nCF-Access + Bearer + HMAC"| EDGE["Cloudflare Edge\n+ Access Policy"]
  EDGE -->|"2. Outbound QUIC/TLS\ncloudflared tunnel"| GW["cfworker-online\n127.0.0.1:8788 (Go)"]
  GW -->|"3. RFC 8484 DoH\n(bootstrap IP + TLS SNI)"| DOH["DoH Upstream\n(1.1.1.1 / 9.9.9.9 / Custom)"]
  GW -->|"4. Dial verified IP via\nbound NIC (eth0 / Ethernet)"| UP["Target HTTPS Host\n(Allowlisted Publisher / API)"]
  HOST["Local Host / cloudflared\n(optional stub)"] -.->|"127.0.0.1:5353 UDP/TCP"| GW
```

### Request Pipeline (End-to-End)
1. **Ingress Guard**: Accept HTTP/1.1 or h2c strictly on loopback (`127.0.0.1:8788`). Reject oversized request bodies (`> 64 KiB` metadata body).
2. **Authentication**:
   - Optional Cloudflare Access JWT verification (`Cf-Access-Jwt-Assertion` against team JWKS).
   - Constant-time Bearer token lookup (`Authorization: Bearer <token>`), binding the request to a named client profile (`clients[].name` and optional scoped policy).
   - Optional/Recommended HMAC-SHA256 verification:
     - Timestamp header: `X-CFWO-Timestamp` (or compat `X-StudyLog-Timestamp`), must satisfy `|now - ts| <= skew_seconds` (default `60s`).
     - Signature header: `X-CFWO-Signature` (or compat `X-StudyLog-Signature`), computed as:
       `HMAC_SHA256(hmac_secret, "<timestamp>\n<sha256_hex(raw_body)>")`.
     - Replay cache retains seen `(client, signature)` pairs for `2 * skew_seconds`.
3. **URL & Policy Validation**:
   - Require `https://` scheme (no `http://`, no embedded `user:pass@` credentials, no non-standard ports unless explicitly allowed in policy).
   - Match target `(host, path)` against the active policy allowlist (supports exact host `ieeexplore.ieee.org`, suffix wildcard `*.sciencedirectassets.com`, and path prefix pinning `raw.githubusercontent.com/mlresearch/v*/`).
4. **Encrypted DNS Resolution (DoH) + SSRF Gate**:
   - Resolve target hostname via configured **DoH resolver** (cache hit within `[min_ttl, max_ttl]`, or RFC 8484 query over TLS to pinned bootstrap IP).
   - Filter returned `A` / `AAAA` records by `egress.ip_family` (`ipv4` | `ipv6` | `dual`).
   - **SSRF Check**: Reject if **any** selected IP falls into denied ranges:
     - IPv4: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT), `127.0.0.0/8`, `169.254.0.0/16` (Link-Local / Cloud Metadata), `172.16.0.0/12`, `192.0.0.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4`.
     - IPv6: `::/128`, `::1/128`, `::ffff:0:0/96` (IPv4-mapped checked against IPv4 list), `fc00::/7` (ULA), `fe80::/10` (Link-Local), `ff00::/8` (Multicast).
5. **NIC-Bound Dial & Dial-Time IP Pinning**:
   - Open TCP connection **directly to the verified IP** (bypassing OS DNS completely -> eliminates DNS rebinding TOCTOU).
   - Bind socket to the configured **egress network interface** / **source IP** via OS-native socket controls.
   - Perform TLS 1.2+ handshake with `ServerName = targetHost` and full certificate chain verification (`InsecureSkipVerify` is never permitted).
6. **Manual Redirect Loop (`max_redirects`, default 5)**:
   - On `301/302/303/307/308`, resolve relative `Location`, and re-run **Steps 3 → 5** on every hop (strip sensitive headers on cross-host redirect).
7. **Streaming Response & Guardrails**:
   - Enforce `max_response_bytes` (default `25 MiB`) both via `Content-Length` pre-check and `io.LimitReader` streaming cap.
   - Optional `expect_pdf: true`: verify `%PDF-` magic bytes within first 64 bytes; if HTML landing page is returned and `extract_citation_pdf: true`, extract `<meta name="citation_pdf_url">` (or PDF href) and re-run Steps 3 → 7 on the extracted HTTPS URL.
   - Emit `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and diagnostic headers (`X-CFWO-Final-Host`, `X-CFWO-Egress-Interface`, `X-CFWO-DNS-Source`).

---

## 3. Egress Network Interface Binding Specification

Campus and dual-homed hosts often have multiple interfaces (e.g., corporate/campus Ethernet with IP-authorized subscriptions + Wi-Fi or VPN on another subnet). `cfworker-online` guarantees deterministic egress routing:

| OS | Mechanism in `net.Dialer` | Notes |
| --- | --- | --- |
| **Linux** | `SO_BINDTODEVICE` (`setsockopt`) + `LocalAddr` set to NIC's active IP | `SO_BINDTODEVICE` enforces strict interface egress even with asymmetric routing tables; if running unprivileged without `CAP_NET_RAW`, falls back to `LocalAddr` (logged as warning at startup, or hard-fail if `egress.strict_bind: true`). |
| **macOS (Darwin)** | `IP_BOUND_IF` / `IPV6_BOUND_IF` (`setsockopt` with `net.Interface.Index`) + `LocalAddr` | Works without root privileges on macOS. |
| **Windows** | `IP_UNICAST_IF` / `IPV6_UNICAST_IF` (`setsockopt` with interface index in network byte order for IPv4 / host byte order for IPv6) + `LocalAddr` | Enforces adapter selection even when another adapter (e.g. Wi-Fi) has a lower interface metric. |

### Interface Resolution & DHCP Resilience
- At startup, `cfworker-online` resolves `egress.interface` via `net.InterfaceByName`, verifies `FlagUp` and `!FlagLoopback`, and selects the active global unicast IP matching `egress.ip_family`.
- A lightweight background watcher (every `30s`, or immediately on `EADDRNOTAVAIL` / `WSAEADDRNOTAVAIL`) refreshes the interface's IP address if DHCP renews it.
- Separate dialer profiles allow:
  - **Target traffic** -> bound to `egress.interface` (e.g., campus Ethernet).
  - **DoH queries** -> independently controlled by `dns.egress_interface` (`"inherit"` | `"default"` | explicit interface name), so DoH works even if the campus NIC blocks external `1.1.1.1:443` or vice versa.
- **IPv4 Preference**: `egress.ip_family: ipv4` is recommended for campus library access because most university publisher IP whitelists cover campus IPv4 blocks only.

---

## 4. Local DNS-over-HTTPS (DoH) Specification

### 4.1 Internal DoH Resolver (Always Active for Gateway Traffic)
- **Wire Protocol**: RFC 8484 (`POST` with `Content-Type: application/dns-message`, `Accept: application/dns-message`) over HTTP/2 + TLS 1.2+.
- **Bootstrap Pinning**: Each upstream specifies `url` + explicit `bootstrap_ips` (e.g., `https://cloudflare-dns.com/dns-query` with `["1.1.1.1", "1.0.0.1"]`). The dialer connects directly to `bootstrap_ips` with TLS `ServerName` set to the URL host, eliminating any reliance on the host's plaintext UDP/53 resolver.
- **Failover & Caching**:
  - Ordered or parallel-race (`strategy: failover | fastest`) across configured DoH upstreams.
  - Respects DNS record TTL clamped to `[min_ttl, max_ttl]` (default `60s`–`3600s`), bounded LRU (`max_entries: 4096`).
  - `fail_closed: true` (default): never silently falls back to OS UDP/53.
- **Optional Split-Horizon (`dns.split_rules`)**:
  - Only for explicitly listed internal suffixes (e.g. `*.lib.campus.edu`) that cannot resolve on public DoH; still subject to explicit `allowlist` and SSRF policies.

### 4.2 Optional Local DoH Stub Listener (`dns.local_stub`)
To protect DNS queries for the local host and `cloudflared` itself:
- When `dns.local_stub.enabled: true`, `cfworker-online` also binds a lightweight DNS server on `127.0.0.1:5353` (or `127.0.0.1:53` with admin/root capability) over UDP + TCP.
- Every incoming standard DNS query is forwarded through the same encrypted RFC 8484 DoH upstream pool + TTL cache.
- Strictly refuses non-loopback bind addresses unless `allow_non_loopback: true` is explicitly set (prevents accidental open DNS resolver exposure).

---

## 5. Wire Protocol (Cloudflare Worker Interface)

### 5.1 `POST /v1/fetch` (Canonical Endpoint)
**Request Headers**:
- `Content-Type: application/json`
- `Authorization: Bearer <token>`
- `X-CFWO-Timestamp: <unix_seconds>` *(required when HMAC enabled)*
- `X-CFWO-Signature: <hex_hmac_sha256>` *(required when HMAC enabled)*
- `CF-Access-Client-Id` / `CF-Access-Client-Secret` *(consumed by Cloudflare Access edge)*

**Request Body**:
```json
{
  "url": "https://ieeexplore.ieee.org/document/10456789",
  "method": "GET",
  "headers": {
    "Accept": "application/pdf, text/html;q=0.8"
  },
  "follow_redirects": true,
  "max_bytes": 26214400,
  "expect_pdf": true,
  "extract_citation_pdf": true
}
```

**Response**:
- Status: `200 OK` (streamed upstream body)
- Headers:
  - `Content-Type`: upstream content type (`application/pdf`, `application/json`, etc.)
  - `Cache-Control: no-store`
  - `X-Content-Type-Options: nosniff`
  - `X-CFWO-Final-Host`: final upstream hostname after redirects
  - `X-CFWO-Egress-Interface`: interface used for outbound dial
  - `X-CFWO-DNS-Source`: `doh:<upstream>` or `cache`

**Error Codes (JSON `{"error": "<code>", "detail": "<msg>"}`)**:
- `401`: `invalid_token`, `missing_hmac`, `timestamp_expired`, `invalid_hmac`, `replay_detected`, `invalid_cf_access_jwt`
- `403`: `https_required`, `host_not_allowed`, `path_not_allowed`, `ssrf_blocked_ip`
- `413`: `response_too_large`
- `429`: `concurrency_limit_reached`, `rate_limit_exceeded`
- `502`: `dns_doh_failed`, `upstream_http_error`, `upstream_not_pdf`, `too_many_redirects`, `egress_bind_failed`

### 5.2 StudyLog Backward-Compatible Endpoints
- `POST /fetch-pdf`: Alias of `/v1/fetch` with `expect_pdf: true`, `extract_citation_pdf: true`, accepts `X-StudyLog-Timestamp` & `X-StudyLog-Signature`.
- `POST /fetch-meta`: Alias of `/v1/fetch` with `expect_pdf: false`, `max_bytes: 2097152`.

### 5.3 Optional Path Reverse-Proxy Mode (`GET /p/{host}/{path...}`)
Enabled when `server.enable_path_proxy: true`:
- Worker issues standard `GET https://egress.yourdomain.com/p/ieeexplore.ieee.org/stampPDF/getPDF.jsp?arnumber=123` with Bearer + CF Access headers.
- Reconstructs `https://{host}/{path}?{query}` and routes through the exact same Allowlist -> DoH -> SSRF -> NIC-bound dial pipeline.

### 5.4 Operations Endpoints
- `GET /healthz`: Unauthenticated liveness probe (`{"ok": true, "egress": "eth0", "egress_ip": "...", "doh": "healthy"}` — omit IPs if `server.minimal_healthz: true`).
- `GET /v1/interfaces`: Authenticated endpoint listing available host network interfaces, status (`up`/`down`), and IPv4/IPv6 addresses for easy remote troubleshooting.

---

## 6. YAML Configuration Schema

See [config.example.yaml](./config.example.yaml) for a fully annotated example. Top-level sections:

| Section | Responsibility |
| --- | --- |
| `server` | Loopback listen address (`127.0.0.1:8788`), timeouts, max concurrency, path-proxy toggle, structured logging (`json`/`text`). |
| `auth` | Named client Bearer tokens (`${ENV_VAR}` supported), HMAC-SHA256 secret & clock skew window, optional Cloudflare Access JWT team domain & AUD verification. |
| `egress` | Target `interface` name or `source_ip`, `ip_family` (`ipv4`/`ipv6`/`dual`), `strict_bind`, DHCP refresh interval, optional upstream HTTP/HTTPS/SOCKS5 proxy fallback. |
| `dns` | DoH upstreams (`url`, `bootstrap_ips`, `timeout`), `strategy` (`failover`/`fastest`), `fail_closed`, cache TTL bounds, independent `egress_interface`, optional `split_rules`, optional `local_stub` listener. |
| `security` | Policy `mode` (`allowlist`), allowed hosts/wildcards, path-pinned host rules (e.g. `raw.githubusercontent.com/mlresearch/v*/`), `block_private_ips` (default `true`, non-disableable for public hosts), `max_redirects`, `max_response_bytes`, per-client rate limits. |
| `observability` | Structured access logs (scrubbing query secrets & auth headers), optional Prometheus `/metrics` on loopback. |

---

## 7. Security Threat Model & Mitigations

| Threat | Mitigation |
| --- | --- |
| Unauthorized public internet access | Bind strictly to `127.0.0.1`; expose only via outbound `cloudflared` protected by Cloudflare Access Service Token + Bearer + HMAC-SHA256. |
| Request replay / tampering | HMAC-SHA256 binds `timestamp + SHA256(body)`; `±60s` window + in-memory replay cache. |
| SSRF to campus LAN / cloud metadata (`169.254.169.254`, `10.0.0.0/8`, `127.0.0.1`) | Host allowlist + dial-time IP validation against full private/reserved IPv4 & IPv6 CIDR tables on initial request and every redirect hop. |
| DNS poisoning / hijacking / snooping on campus network | Internal RFC 8484 DoH over TLS directly to bootstrap IPs (`fail_closed: true`) + optional local `127.0.0.1` DoH stub. |
| DNS rebinding (TOCTOU) | Dialer connects directly to the exact IP validated from the DoH response; OS resolver is never invoked a second time. |
| Egress traffic leaking onto wrong NIC (e.g. Wi-Fi instead of campus Ethernet) | OS-level interface binding (`SO_BINDTODEVICE` / `IP_BOUND_IF` / `IP_UNICAST_IF`) + `LocalAddr` pinning + `strict_bind: true`. |
| OOM / slowloris DoS | Bounded request body (`64 KiB`), streaming response cap (`25 MiB`), concurrency semaphore, connect/TLS/response header/total timeouts. |

---

## 8. CLI & Deployment Lifecycle

```text
cfworker-online run   -c config.yaml   # Start gateway (and optional local DoH stub)
cfworker-online check -c config.yaml   # Validate YAML, verify NIC exists, probe DoH upstreams
cfworker-online ifaces                 # List local network interfaces, indices, and IPv4/IPv6 addresses
```

### Planned Repository Layout (Implementation Phase)
```text
cfworker-online/
├── SPEC.md                    # This specification
├── README.md                  # Quickstart & operational guide
├── config.example.yaml        # Annotated production YAML template
├── cloudflared.example.yaml   # Matching Cloudflare Tunnel ingress config
├── go.mod
├── cmd/cfworker-online/
│   └── main.go                # CLI entry (run / check / ifaces)
└── internal/
    ├── config/                # YAML loader, ${ENV} expansion, validation, SIGHUP reload
    ├── auth/                  # Bearer, HMAC-SHA256 replay cache, optional CF Access JWT
    ├── dns/                   # RFC 8484 DoH client, bootstrap dialer, cache, local DNS stub
    ├── egress/                # Cross-platform NIC binding (linux/darwin/windows) + DHCP watcher
    ├── security/              # Allowlist matcher, path pinning, SSRF CIDR validator
    └── gateway/               # HTTP server, /v1/fetch, /fetch-pdf, /p/{host}, redirect engine
```
