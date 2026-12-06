package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sudogeeker/cfworker-online/internal/config"
	"github.com/sudogeeker/cfworker-online/internal/security"
)

// ErrorCode identifies standardized SPEC Section 5.1 auth and rate-limit errors.
type ErrorCode string

const (
	CodeInvalidToken       ErrorCode = "invalid_token"
	CodeMissingHMAC        ErrorCode = "missing_hmac"
	CodeTimestampExpired   ErrorCode = "timestamp_expired"
	CodeInvalidHMAC        ErrorCode = "invalid_hmac"
	CodeReplayDetected     ErrorCode = "replay_detected"
	CodeInvalidCFAccessJWT ErrorCode = "invalid_cf_access_jwt"
	CodeRateLimitExceeded  ErrorCode = "rate_limit_exceeded"
)

// AuthError wraps an authentication or rate-limit failure with HTTP status & error code.
type AuthError struct {
	Status     int
	Code       ErrorCode
	Detail     string
	RetryAfter int // seconds, optional for 429
}

func (e *AuthError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Detail)
}

// AuthenticatedClient describes the verified caller identity and its active policy.
type AuthenticatedClient struct {
	Name   string
	Policy *security.Policy
}

// AuthenticateOptions controls per-endpoint authentication behavior.
type AuthenticateOptions struct {
	AllowStudyLogHeaders bool
	SkipHMAC             bool
	SkipRateLimit        bool
}

type compiledClient struct {
	name       string
	tokenHash  [32]byte
	hmacSecret []byte
	skew       time.Duration
	rpm        int
	policy     *security.Policy
}

type tokenBucket struct {
	tokens     float64
	maxTokens  float64
	refillRate float64 // tokens per second
	lastRefill time.Time
}

// Authenticator handles Cloudflare Access JWT, constant-time Bearer tokens,
// HMAC-SHA256 replay-protected signatures, and per-client rate limits.
type Authenticator struct {
	nowFn      func() time.Time
	jwksClient *http.Client

	mu        sync.RWMutex
	cfAccess  *CFAccessVerifier
	clients   []compiledClient
	limiters  map[string]*tokenBucket
	replayMu  sync.Mutex
	replay    map[string]time.Time
	lastSweep time.Time
}

// NewAuthenticator compiles authentication state from configuration.
func NewAuthenticator(cfg *config.Config, jwksClient *http.Client) *Authenticator {
	a := &Authenticator{
		nowFn:      time.Now,
		jwksClient: jwksClient,
		limiters:   make(map[string]*tokenBucket),
		replay:     make(map[string]time.Time),
	}
	a.Reload(cfg)
	return a
}

// Reload atomically updates clients, policies, rate limits, and Cloudflare Access
// settings during SIGHUP hot-reload while retaining active replay entries.
func (a *Authenticator) Reload(cfg *config.Config) {
	basePolicy := security.NewPolicy(cfg.Security)
	compiled := make([]compiledClient, 0, len(cfg.Auth.Clients))
	newLimiters := make(map[string]*tokenBucket, len(cfg.Auth.Clients))

	a.mu.Lock()
	defer a.mu.Unlock()

	for _, cl := range cfg.Auth.Clients {
		skew := time.Duration(cl.HMACSkewSeconds) * time.Second
		if skew <= 0 {
			skew = 60 * time.Second
		}
		cc := compiledClient{
			name:       cl.Name,
			tokenHash:  sha256.Sum256([]byte(cl.BearerToken)),
			hmacSecret: []byte(cl.HMACSecret),
			skew:       skew,
			rpm:        cl.RateLimitRPM,
			policy:     security.NewClientPolicy(cfg.Security, basePolicy, cl),
		}
		compiled = append(compiled, cc)

		if cl.RateLimitRPM > 0 {
			burst := math.Max(2, float64(cl.RateLimitRPM)/6.0)
			if float64(cl.RateLimitRPM) < burst {
				burst = float64(cl.RateLimitRPM)
			}
			newLimiters[cl.Name] = &tokenBucket{
				tokens:     burst,
				maxTokens:  burst,
				refillRate: float64(cl.RateLimitRPM) / 60.0,
				lastRefill: a.nowFn(),
			}
		}
	}

	var cfv *CFAccessVerifier
	if cfg.Auth.CloudflareAccess.Enabled {
		cfv = NewCFAccessVerifier(
			cfg.Auth.CloudflareAccess.TeamDomain,
			cfg.Auth.CloudflareAccess.AudienceTag,
			cfg.Auth.CloudflareAccess.JWKSRefreshInterval.Duration,
			a.jwksClient,
		)
		cfv.nowFn = a.nowFn
	}

	a.cfAccess = cfv
	a.clients = compiled
	a.limiters = newLimiters
}

// Authenticate validates CF Access JWT, Bearer token, HMAC-SHA256 signature +
// replay protection, and per-client rate limits.
func (a *Authenticator) Authenticate(ctx context.Context, r *http.Request, rawBody []byte, opts AuthenticateOptions) (*AuthenticatedClient, error) {
	a.mu.RLock()
	cfv := a.cfAccess
	clients := a.clients
	a.mu.RUnlock()

	// 1. Optional Cloudflare Access JWT verification.
	if cfv != nil {
		jwtToken := r.Header.Get("Cf-Access-Jwt-Assertion")
		if err := cfv.Verify(ctx, jwtToken); err != nil {
			return nil, &AuthError{
				Status: http.StatusUnauthorized,
				Code:   CodeInvalidCFAccessJWT,
				Detail: err.Error(),
			}
		}
	}

	// 2. Constant-time Bearer token lookup across all clients.
	token, ok := extractBearerToken(r.Header.Get("Authorization"))
	if !ok {
		return nil, &AuthError{
			Status: http.StatusUnauthorized,
			Code:   CodeInvalidToken,
			Detail: "missing or malformed Authorization Bearer token",
		}
	}
	providedHash := sha256.Sum256([]byte(token))

	matchedIdx := -1
	for i := range clients {
		if subtle.ConstantTimeCompare(providedHash[:], clients[i].tokenHash[:]) == 1 {
			matchedIdx = i
		}
	}
	if matchedIdx < 0 {
		return nil, &AuthError{
			Status: http.StatusUnauthorized,
			Code:   CodeInvalidToken,
			Detail: "bearer token is not recognized",
		}
	}
	client := clients[matchedIdx]

	// 3. HMAC-SHA256 verification + replay cache when client has hmac_secret configured.
	if len(client.hmacSecret) > 0 && !opts.SkipHMAC {
		if err := a.verifyHMAC(r, rawBody, client, opts.AllowStudyLogHeaders); err != nil {
			return nil, err
		}
	}

	// 4. Per-client rate limit.
	if client.rpm > 0 && !opts.SkipRateLimit {
		if retryAfter, allowed := a.allowRate(client.name); !allowed {
			return nil, &AuthError{
				Status:     http.StatusTooManyRequests,
				Code:       CodeRateLimitExceeded,
				Detail:     fmt.Sprintf("client %q exceeded rate limit (%d rpm)", client.name, client.rpm),
				RetryAfter: retryAfter,
			}
		}
	}

	return &AuthenticatedClient{
		Name:   client.name,
		Policy: client.policy,
	}, nil
}

func (a *Authenticator) verifyHMAC(r *http.Request, rawBody []byte, client compiledClient, allowStudyLog bool) error {
	tsStr := strings.TrimSpace(r.Header.Get("X-CFWO-Timestamp"))
	sigStr := strings.TrimSpace(r.Header.Get("X-CFWO-Signature"))
	if allowStudyLog {
		if tsStr == "" {
			tsStr = strings.TrimSpace(r.Header.Get("X-StudyLog-Timestamp"))
		}
		if sigStr == "" {
			sigStr = strings.TrimSpace(r.Header.Get("X-StudyLog-Signature"))
		}
	}

	if tsStr == "" || sigStr == "" {
		return &AuthError{
			Status: http.StatusUnauthorized,
			Code:   CodeMissingHMAC,
			Detail: "missing required HMAC timestamp or signature header",
		}
	}

	tsSec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return &AuthError{
			Status: http.StatusUnauthorized,
			Code:   CodeTimestampExpired,
			Detail: "invalid unix timestamp in HMAC header",
		}
	}

	now := a.nowFn()
	diff := now.Sub(time.Unix(tsSec, 0))
	if diff < 0 {
		diff = -diff
	}
	if diff > client.skew {
		return &AuthError{
			Status: http.StatusUnauthorized,
			Code:   CodeTimestampExpired,
			Detail: fmt.Sprintf("timestamp skew %s exceeds allowed window %s", diff.Round(time.Second), client.skew),
		}
	}

	providedSig, err := hex.DecodeString(sigStr)
	if err != nil || len(providedSig) != sha256.Size {
		return &AuthError{
			Status: http.StatusUnauthorized,
			Code:   CodeInvalidHMAC,
			Detail: "HMAC signature must be a 64-character hex string",
		}
	}

	expectedSig := ComputeHMAC(client.hmacSecret, tsSec, rawBody)
	if subtle.ConstantTimeCompare(providedSig, expectedSig) != 1 {
		return &AuthError{
			Status: http.StatusUnauthorized,
			Code:   CodeInvalidHMAC,
			Detail: "HMAC-SHA256 signature verification failed",
		}
	}

	// Replay cache retains seen (client, signature) pairs for 2 * skew_seconds.
	replayKey := client.name + "|" + strings.ToLower(sigStr)
	ttl := 2 * client.skew
	if err := a.recordOrRejectReplay(replayKey, now, ttl); err != nil {
		return &AuthError{
			Status: http.StatusUnauthorized,
			Code:   CodeReplayDetected,
			Detail: "replayed HMAC signature rejected",
		}
	}
	return nil
}

// ComputeHMAC computes HMAC_SHA256(secret, "<timestamp>\n<sha256_hex(rawBody)>").
func ComputeHMAC(secret []byte, timestamp int64, rawBody []byte) []byte {
	bodySum := sha256.Sum256(rawBody)
	msg := fmt.Sprintf("%d\n%x", timestamp, bodySum)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(msg))
	return mac.Sum(nil)
}

func (a *Authenticator) recordOrRejectReplay(key string, now time.Time, ttl time.Duration) error {
	a.replayMu.Lock()
	defer a.replayMu.Unlock()

	if len(a.replay) > 10000 || now.Sub(a.lastSweep) > time.Minute {
		for k, exp := range a.replay {
			if !now.Before(exp) {
				delete(a.replay, k)
			}
		}
		a.lastSweep = now
	}

	if exp, exists := a.replay[key]; exists && now.Before(exp) {
		return errors.New("replay detected")
	}
	a.replay[key] = now.Add(ttl)
	return nil
}

func (a *Authenticator) allowRate(clientName string) (retryAfter int, allowed bool) {
	a.mu.Lock()
	defer a.mu.Unlock()

	tb, ok := a.limiters[clientName]
	if !ok {
		return 0, true
	}
	now := a.nowFn()
	elapsed := now.Sub(tb.lastRefill).Seconds()
	if elapsed > 0 {
		tb.tokens = math.Min(tb.maxTokens, tb.tokens+elapsed*tb.refillRate)
		tb.lastRefill = now
	}
	if tb.tokens >= 1.0 {
		tb.tokens -= 1.0
		return 0, true
	}
	needed := (1.0 - tb.tokens) / tb.refillRate
	secs := int(math.Ceil(needed))
	if secs < 1 {
		secs = 1
	}
	return secs, false
}

func extractBearerToken(header string) (string, bool) {
	header = strings.TrimSpace(header)
	if len(header) < 7 || !strings.EqualFold(header[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(header[7:])
	if tok == "" {
		return "", false
	}
	return tok, true
}
