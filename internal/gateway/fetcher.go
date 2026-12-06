package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"

	"github.com/sudogeeker/cfworker-online/internal/config"
	"github.com/sudogeeker/cfworker-online/internal/dns"
	"github.com/sudogeeker/cfworker-online/internal/egress"
	"github.com/sudogeeker/cfworker-online/internal/observability"
	"github.com/sudogeeker/cfworker-online/internal/security"
)

const (
	maxHTMLExtractBytes    = 2 * 1024 * 1024 // 2 MiB landing-page HTML cap for citation_pdf_url extraction
	smallExactCapThreshold = 512 * 1024      // pre-read up to cap+1 when max_bytes <= 512 KiB for exact 413 on chunked bodies
	streamSniffBytes       = 64 * 1024
)

// IPResolver abstracts internal encrypted DoH DNS resolution.
type IPResolver interface {
	LookupIP(ctx context.Context, host, ipFamily string) (*dns.ResolveResult, error)
}

// FetchRequest describes a normalized outbound fetch instruction.
type FetchRequest struct {
	URL                string
	Method             string
	Headers            map[string]string
	Body               []byte
	FollowRedirects    bool
	MaxBytes           int64
	ExpectPDF          bool
	ExtractCitationPDF bool
}

// FetchResponse holds the verified upstream response stream and diagnostic metadata.
type FetchResponse struct {
	ContentType     string
	FinalHost       string
	EgressInterface string
	DNSSource       string
	Body            io.ReadCloser
}

// Fetcher executes the end-to-end outbound pipeline:
// Policy -> DoH -> SSRF -> NIC-bound IP-pinned Dial -> TLS -> Manual Redirect Loop -> PDF & Cap Guardrails.
type Fetcher struct {
	resolver    IPResolver
	binder      *egress.Binder
	logger      *slog.Logger
	metrics     *observability.Metrics
	ipValidator security.IPValidator
	tlsMutator  func(*tls.Config)

	egressCfg   config.EgressConfig
	securityCfg atomic.Pointer[config.SecurityConfig]
}

// FetcherOption customizes Fetcher behavior (used in integration tests).
type FetcherOption func(*Fetcher)

// WithIPValidator overrides SSRF IP validation (intended strictly for unit tests against 127.0.0.1).
func WithIPValidator(fn security.IPValidator) FetcherOption {
	return func(f *Fetcher) {
		f.ipValidator = fn
	}
}

// WithTLSConfigMutator customizes outbound TLS config (intended strictly for unit tests with test CAs).
func WithTLSConfigMutator(fn func(*tls.Config)) FetcherOption {
	return func(f *Fetcher) {
		f.tlsMutator = fn
	}
}

// NewFetcher constructs a production Fetcher with fail-closed SSRF validation.
func NewFetcher(
	cfg *config.Config,
	resolver IPResolver,
	binder *egress.Binder,
	logger *slog.Logger,
	metrics *observability.Metrics,
	opts ...FetcherOption,
) *Fetcher {
	if logger == nil {
		logger = slog.Default()
	}
	f := &Fetcher{
		resolver:    resolver,
		binder:      binder,
		logger:      logger,
		metrics:     metrics,
		ipValidator: security.ValidatePublicIPs,
		egressCfg:   cfg.Egress,
	}
	sc := cfg.Security
	f.securityCfg.Store(&sc)
	for _, opt := range opts {
		opt(f)
	}
	return f
}

// UpdateSecurityConfig atomically updates max_redirects and max_response_bytes on hot-reload.
func (f *Fetcher) UpdateSecurityConfig(sc config.SecurityConfig) {
	copyCfg := sc
	f.securityCfg.Store(&copyCfg)
}

var forbiddenRequestHeaders = map[string]struct{}{
	"connection":              {},
	"host":                    {},
	"keep-alive":              {},
	"proxy-authenticate":      {},
	"proxy-authorization":     {},
	"te":                      {},
	"trailer":                 {},
	"transfer-encoding":       {},
	"upgrade":                 {},
	"cf-access-client-id":     {},
	"cf-access-client-secret": {},
	"cf-access-jwt-assertion": {},
	"x-cfwo-timestamp":        {},
	"x-cfwo-signature":        {},
	"x-studylog-timestamp":    {},
	"x-studylog-signature":    {},
}

var crossHostStripHeaders = []string{
	"Authorization",
	"Cookie",
	"Proxy-Authorization",
	"X-Api-Key",
}

// Fetch runs the full security-hardened outbound request pipeline.
func (f *Fetcher) Fetch(ctx context.Context, policy *security.Policy, req FetchRequest) (*FetchResponse, error) {
	secCfg := f.securityCfg.Load()

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	default:
		return nil, &APIError{
			Status: http.StatusBadRequest,
			Code:   ErrCodeInvalidRequest,
			Detail: fmt.Sprintf("unsupported upstream HTTP method %q (allowed: GET, HEAD, POST)", method),
		}
	}

	maxBytes := secCfg.MaxResponseBytes
	if req.MaxBytes > 0 && req.MaxBytes < maxBytes {
		maxBytes = req.MaxBytes
	}

	reqCtx, cancel := context.WithTimeout(ctx, f.egressCfg.RequestTimeout.Duration)
	// Note: cancel is transferred to the returned response body closer on success,
	// or invoked immediately on error.
	keepAliveCancel := false
	defer func() {
		if !keepAliveCancel {
			cancel()
		}
	}()

	headers := sanitizeHeaders(req.Headers, f.egressCfg.UserAgent)

	resp, finalURL, dnsSource, err := f.executeWithRedirects(reqCtx, policy, req.URL, method, headers, req.Body, req.FollowRedirects, secCfg.MaxRedirects)
	if err != nil {
		return nil, err
	}

	// Verify 2xx response.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, &APIError{
			Status: http.StatusBadGateway,
			Code:   ErrCodeUpstreamHTTPError,
			Detail: fmt.Sprintf("upstream %s returned HTTP %d", finalURL.Host, resp.StatusCode),
		}
	}

	// Pre-check Content-Length if known.
	if resp.ContentLength > maxBytes {
		_ = resp.Body.Close()
		return nil, &APIError{
			Status: http.StatusRequestEntityTooLarge,
			Code:   ErrCodeResponseTooLarge,
			Detail: fmt.Sprintf("upstream Content-Length %d exceeds limit %d bytes", resp.ContentLength, maxBytes),
		}
	}

	// HEAD requests have no body.
	if method == http.MethodHead {
		_ = resp.Body.Close()
		return &FetchResponse{
			ContentType:     resp.Header.Get("Content-Type"),
			FinalHost:       finalURL.Host,
			EgressInterface: f.binder.Label(),
			DNSSource:       dnsSource,
			Body:            io.NopCloser(bytes.NewReader(nil)),
		}, nil
	}

	// Handle expect_pdf verification and optional citation_pdf_url extraction.
	if req.ExpectPDF {
		head, readErr := readUpTo(resp.Body, pdfMagicScanLimit)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			_ = resp.Body.Close()
			return nil, &APIError{
				Status: http.StatusBadGateway,
				Code:   ErrCodeUpstreamHTTPError,
				Detail: fmt.Sprintf("read upstream response header bytes: %v", readErr),
			}
		}

		if !HasPDFMagic(head) {
			ct := resp.Header.Get("Content-Type")
			if req.ExtractCitationPDF && LooksLikeHTML(ct, head) {
				restLimit := int64(maxHTMLExtractBytes - len(head))
				var rest []byte
				if restLimit > 0 {
					rest, _ = io.ReadAll(io.LimitReader(resp.Body, restLimit))
				}
				_ = resp.Body.Close()

				htmlDoc := append(head, rest...)
				if pdfURL, found := ExtractCitationPDFURL(finalURL.URL, htmlDoc); found {
					f.logger.Debug("extracted citation_pdf_url from landing page",
						"from_host", finalURL.Host,
						"pdf_url", observability.ScrubURL(pdfURL))

					// Re-run full pipeline (Steps 3 -> 7) on extracted HTTPS URL with extraction disabled.
					nextReq := req
					nextReq.URL = pdfURL
					nextReq.Method = http.MethodGet
					nextReq.Body = nil
					nextReq.ExtractCitationPDF = false
					nextReq.ExpectPDF = true
					return f.Fetch(ctx, policy, nextReq)
				}
			} else {
				_ = resp.Body.Close()
			}
			return nil, &APIError{
				Status: http.StatusBadGateway,
				Code:   ErrCodeUpstreamNotPDF,
				Detail: fmt.Sprintf("upstream %s did not return a valid PDF (missing %%PDF- magic header)", finalURL.Host),
			}
		}

		// Valid PDF header confirmed; check if head itself exceeds maxBytes.
		if int64(len(head)) > maxBytes {
			_ = resp.Body.Close()
			return nil, &APIError{
				Status: http.StatusRequestEntityTooLarge,
				Code:   ErrCodeResponseTooLarge,
				Detail: fmt.Sprintf("upstream PDF exceeds limit %d bytes", maxBytes),
			}
		}

		ct := resp.Header.Get("Content-Type")
		if ct == "" || strings.EqualFold(ct, "application/octet-stream") {
			ct = "application/pdf"
		}
		stream, err := f.buildCappedStream(head, resp.Body, maxBytes, cancel)
		if err != nil {
			_ = resp.Body.Close()
			return nil, err
		}
		keepAliveCancel = true
		return &FetchResponse{
			ContentType:     ct,
			FinalHost:       finalURL.Host,
			EgressInterface: f.binder.Label(),
			DNSSource:       dnsSource,
			Body:            stream,
		}, nil
	}

	// Standard non-PDF response streaming with cap enforcement.
	stream, err := f.buildCappedStream(nil, resp.Body, maxBytes, cancel)
	if err != nil {
		_ = resp.Body.Close()
		return nil, err
	}
	keepAliveCancel = true
	return &FetchResponse{
		ContentType:     resp.Header.Get("Content-Type"),
		FinalHost:       finalURL.Host,
		EgressInterface: f.binder.Label(),
		DNSSource:       dnsSource,
		Body:            stream,
	}, nil
}

func (f *Fetcher) buildCappedStream(prefix []byte, body io.ReadCloser, maxBytes int64, cancel context.CancelFunc) (io.ReadCloser, error) {
	// For smaller max_bytes (or initial sniff window), read ahead to catch chunked
	// overflows BEFORE committing HTTP 200 headers.
	sniffLimit := int64(streamSniffBytes)
	if maxBytes <= smallExactCapThreshold {
		sniffLimit = maxBytes + 1
	}
	remainingForSniff := sniffLimit - int64(len(prefix))
	var extra []byte
	var hitEOF bool
	if remainingForSniff > 0 {
		buf, err := readUpTo(body, remainingForSniff)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, &APIError{
				Status: http.StatusBadGateway,
				Code:   ErrCodeUpstreamHTTPError,
				Detail: fmt.Sprintf("read upstream body: %v", err),
			}
		}
		extra = buf
		hitEOF = errors.Is(err, io.EOF)
	}

	buffered := make([]byte, 0, len(prefix)+len(extra))
	buffered = append(buffered, prefix...)
	buffered = append(buffered, extra...)

	if int64(len(buffered)) > maxBytes {
		return nil, &APIError{
			Status: http.StatusRequestEntityTooLarge,
			Code:   ErrCodeResponseTooLarge,
			Detail: fmt.Sprintf("upstream response exceeded limit %d bytes", maxBytes),
		}
	}

	if hitEOF {
		_ = body.Close()
		cancel()
		return io.NopCloser(bytes.NewReader(buffered)), nil
	}

	remaining := maxBytes - int64(len(buffered))
	combined := io.MultiReader(bytes.NewReader(buffered), io.LimitReader(body, remaining))
	return &cancelOnCloseReader{
		r:      combined,
		closer: body,
		cancel: cancel,
	}, nil
}

func (f *Fetcher) executeWithRedirects(
	ctx context.Context,
	policy *security.Policy,
	rawURL string,
	method string,
	headers http.Header,
	body []byte,
	followRedirects bool,
	maxRedirects int,
) (*http.Response, *security.ValidatedURL, string, error) {
	curURL := rawURL
	curMethod := method
	curHeaders := headers.Clone()
	curBody := body

	for hop := 0; ; hop++ {
		validated, err := policy.ValidateURL(curURL)
		if err != nil {
			return nil, nil, "", mapPolicyError(err)
		}

		resp, dnsSource, err := f.doSingleHop(ctx, validated, curMethod, curHeaders, curBody)
		if err != nil {
			return nil, nil, "", err
		}

		if !isRedirectStatus(resp.StatusCode) || !followRedirects {
			return resp, validated, dnsSource, nil
		}

		loc := strings.TrimSpace(resp.Header.Get("Location"))
		_ = resp.Body.Close()
		if loc == "" {
			return nil, nil, "", &APIError{
				Status: http.StatusBadGateway,
				Code:   ErrCodeUpstreamHTTPError,
				Detail: fmt.Sprintf("upstream %s sent %d redirect without Location header", validated.Host, resp.StatusCode),
			}
		}
		if hop >= maxRedirects {
			return nil, nil, "", &APIError{
				Status: http.StatusBadGateway,
				Code:   ErrCodeTooManyRedirects,
				Detail: fmt.Sprintf("exceeded max_redirects (%d)", maxRedirects),
			}
		}

		locURL, err := url.Parse(loc)
		if err != nil {
			return nil, nil, "", &APIError{
				Status: http.StatusBadGateway,
				Code:   ErrCodeUpstreamHTTPError,
				Detail: fmt.Sprintf("invalid redirect Location %q", loc),
			}
		}
		nextURL := validated.URL.ResolveReference(locURL)

		// Per RFC 9110: 303 always becomes GET; 301/302 on POST becomes GET.
		if resp.StatusCode == http.StatusSeeOther ||
			((resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusFound) && curMethod == http.MethodPost) {
			curMethod = http.MethodGet
			curBody = nil
			curHeaders.Del("Content-Type")
			curHeaders.Del("Content-Length")
		}

		// Strip sensitive headers on cross-host redirects.
		nextHost := strings.ToLower(strings.TrimSuffix(nextURL.Hostname(), "."))
		if nextHost != validated.Host {
			for _, h := range crossHostStripHeaders {
				curHeaders.Del(h)
			}
		}

		curURL = nextURL.String()
	}
}

func (f *Fetcher) doSingleHop(
	ctx context.Context,
	target *security.ValidatedURL,
	method string,
	headers http.Header,
	body []byte,
) (*http.Response, string, error) {
	// Step 4: Encrypted DNS Resolution (DoH) + SSRF Gate.
	res, err := f.resolver.LookupIP(ctx, target.Host, f.binder.IPFamily())
	if err != nil {
		return nil, "", &APIError{
			Status: http.StatusBadGateway,
			Code:   ErrCodeDNSDoHFailed,
			Detail: fmt.Sprintf("resolve %s: %v", target.Host, err),
		}
	}

	if err := f.ipValidator(res.Addrs); err != nil {
		return nil, "", &APIError{
			Status: http.StatusForbidden,
			Code:   ErrCodeSSRFBlockedIP,
			Detail: err.Error(),
		}
	}

	pinnedAddrs := append([]netip.Addr(nil), res.Addrs...)

	// Step 5: NIC-Bound Dial & Dial-Time IP Pinning + TLS 1.2+ with ServerName.
	tlsCfg := &tls.Config{
		ServerName:         target.Host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: false, // Never permitted per SPEC Section 2.5.
	}
	if f.tlsMutator != nil {
		f.tlsMutator(tlsCfg)
	}

	tr := &http.Transport{
		DisableKeepAlives:     true, // Single-hop pinned transport; prevents stale sockets & FD leaks.
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   f.egressCfg.TLSHandshakeTimeout.Duration,
		ResponseHeaderTimeout: f.egressCfg.ResponseHeaderTimeout.Duration,
		TLSClientConfig:       tlsCfg,
		DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			var lastErr error
			for _, ip := range pinnedAddrs {
				addr := net.JoinHostPort(ip.String(), target.Port)
				var (
					conn net.Conn
					err  error
				)
				if f.binder.HasUpstreamProxy() {
					conn, err = f.binder.DialTargetProxy(dialCtx, addr)
				} else {
					conn, err = f.binder.DialContext(dialCtx, network, addr)
				}
				if err == nil {
					return conn, nil
				}
				lastErr = err
				if errors.Is(err, egress.ErrBindFailed) {
					return nil, err
				}
			}
			return nil, lastErr
		},
	}

	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, target.URL.String(), bodyReader)
	if err != nil {
		tr.CloseIdleConnections()
		return nil, "", &APIError{
			Status: http.StatusBadRequest,
			Code:   ErrCodeInvalidRequest,
			Detail: fmt.Sprintf("construct upstream request: %v", err),
		}
	}
	for k, vals := range headers {
		for _, v := range vals {
			httpReq.Header.Add(k, v)
		}
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		tr.CloseIdleConnections()
		if errors.Is(err, egress.ErrBindFailed) {
			return nil, "", &APIError{
				Status: http.StatusBadGateway,
				Code:   ErrCodeEgressBindFailed,
				Detail: err.Error(),
			}
		}
		return nil, "", &APIError{
			Status: http.StatusBadGateway,
			Code:   ErrCodeUpstreamHTTPError,
			Detail: fmt.Sprintf("upstream request to %s failed: %v", target.Host, err),
		}
	}

	resp.Body = &transportCloseBody{
		ReadCloser: resp.Body,
		tr:         tr,
	}
	return resp, res.Source, nil
}

func sanitizeHeaders(in map[string]string, defaultUA string) http.Header {
	h := make(http.Header)
	for k, v := range in {
		key := strings.TrimSpace(k)
		if key == "" {
			continue
		}
		if _, blocked := forbiddenRequestHeaders[strings.ToLower(key)]; blocked {
			continue
		}
		h.Set(key, v)
	}
	if h.Get("User-Agent") == "" && defaultUA != "" {
		h.Set("User-Agent", defaultUA)
	}
	return h
}

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func mapPolicyError(err error) *APIError {
	switch {
	case errors.Is(err, security.ErrHTTPSRequired):
		return &APIError{Status: http.StatusForbidden, Code: ErrCodeHTTPSRequired, Detail: err.Error()}
	case errors.Is(err, security.ErrPathNotAllowed):
		return &APIError{Status: http.StatusForbidden, Code: ErrCodePathNotAllowed, Detail: err.Error()}
	default:
		return &APIError{Status: http.StatusForbidden, Code: ErrCodeHostNotAllowed, Detail: err.Error()}
	}
}

func readUpTo(r io.Reader, n int64) ([]byte, error) {
	if n <= 0 {
		return nil, nil
	}
	buf := make([]byte, n)
	var total int
	for int64(total) < n {
		k, err := r.Read(buf[total:])
		total += k
		if err != nil {
			return buf[:total], err
		}
	}
	return buf[:total], nil
}

type transportCloseBody struct {
	io.ReadCloser
	tr *http.Transport
}

func (b *transportCloseBody) Close() error {
	err := b.ReadCloser.Close()
	b.tr.CloseIdleConnections()
	return err
}

type cancelOnCloseReader struct {
	r      io.Reader
	closer io.Closer
	cancel context.CancelFunc
}

func (c *cancelOnCloseReader) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *cancelOnCloseReader) Close() error {
	err := c.closer.Close()
	c.cancel()
	return err
}
