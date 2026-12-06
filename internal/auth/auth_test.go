package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/sudogeeker/cfworker-online/internal/config"
)

const (
	testToken      = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testHMACSecret = "hmac-secret-test-key-1234567890"
)

func makeTestConfig() *config.Config {
	cfg := config.DefaultConfig()
	cfg.Auth.Clients = []config.ClientConfig{
		{
			Name:            "worker-a",
			BearerToken:     testToken,
			HMACSecret:      testHMACSecret,
			HMACSkewSeconds: 60,
			RateLimitRPM:    120,
		},
	}
	cfg.Security.AllowedHosts = []string{"arxiv.org"}
	return &cfg
}

func TestAuthenticatorBearerHMACReplayAndStudyLogCompat(t *testing.T) {
	cfg := makeTestConfig()
	a := NewAuthenticator(cfg, nil)
	now := time.Unix(1700000000, 0)
	a.nowFn = func() time.Time { return now }

	body := []byte(`{"url":"https://arxiv.org/pdf/1706.03762.pdf"}`)
	ts := now.Unix()
	sigHex := hex.EncodeToString(ComputeHMAC([]byte(testHMACSecret), ts, body))

	// 1. Valid canonical headers.
	req := httptest.NewRequest(http.MethodPost, "/v1/fetch", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("X-CFWO-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-CFWO-Signature", sigHex)

	client, err := a.Authenticate(context.Background(), req, body, AuthenticateOptions{})
	if err != nil {
		t.Fatalf("expected valid auth, got: %v", err)
	}
	if client.Name != "worker-a" {
		t.Fatalf("unexpected client name: %s", client.Name)
	}

	// 2. Exact replay must be rejected with replay_detected.
	_, err = a.Authenticate(context.Background(), req, body, AuthenticateOptions{})
	assertAuthCode(t, err, CodeReplayDetected)

	// 3. Invalid token.
	badTokReq := httptest.NewRequest(http.MethodPost, "/v1/fetch", nil)
	badTokReq.Header.Set("Authorization", "Bearer wrong-token-000000000000000000000000")
	_, err = a.Authenticate(context.Background(), badTokReq, body, AuthenticateOptions{})
	assertAuthCode(t, err, CodeInvalidToken)

	// 4. Missing HMAC headers.
	noHMACReq := httptest.NewRequest(http.MethodPost, "/v1/fetch", nil)
	noHMACReq.Header.Set("Authorization", "Bearer "+testToken)
	_, err = a.Authenticate(context.Background(), noHMACReq, body, AuthenticateOptions{})
	assertAuthCode(t, err, CodeMissingHMAC)

	// 5. Expired timestamp.
	oldTS := now.Add(-120 * time.Second).Unix()
	oldSig := hex.EncodeToString(ComputeHMAC([]byte(testHMACSecret), oldTS, body))
	expReq := httptest.NewRequest(http.MethodPost, "/v1/fetch", nil)
	expReq.Header.Set("Authorization", "Bearer "+testToken)
	expReq.Header.Set("X-CFWO-Timestamp", strconv.FormatInt(oldTS, 10))
	expReq.Header.Set("X-CFWO-Signature", oldSig)
	_, err = a.Authenticate(context.Background(), expReq, body, AuthenticateOptions{})
	assertAuthCode(t, err, CodeTimestampExpired)

	// 6. Tampered body -> invalid_hmac.
	ts2 := now.Add(1 * time.Second).Unix()
	sig2 := hex.EncodeToString(ComputeHMAC([]byte(testHMACSecret), ts2, body))
	tampReq := httptest.NewRequest(http.MethodPost, "/v1/fetch", nil)
	tampReq.Header.Set("Authorization", "Bearer "+testToken)
	tampReq.Header.Set("X-CFWO-Timestamp", strconv.FormatInt(ts2, 10))
	tampReq.Header.Set("X-CFWO-Signature", sig2)
	_, err = a.Authenticate(context.Background(), tampReq, []byte(`{"url":"https://evil.com"}`), AuthenticateOptions{})
	assertAuthCode(t, err, CodeInvalidHMAC)

	// 7. StudyLog compatibility headers accepted when enabled.
	ts3 := now.Add(2 * time.Second).Unix()
	sig3 := hex.EncodeToString(ComputeHMAC([]byte(testHMACSecret), ts3, body))
	slReq := httptest.NewRequest(http.MethodPost, "/fetch-pdf", nil)
	slReq.Header.Set("Authorization", "Bearer "+testToken)
	slReq.Header.Set("X-StudyLog-Timestamp", strconv.FormatInt(ts3, 10))
	slReq.Header.Set("X-StudyLog-Signature", sig3)
	if _, err := a.Authenticate(context.Background(), slReq, body, AuthenticateOptions{AllowStudyLogHeaders: true}); err != nil {
		t.Fatalf("expected StudyLog compat headers to succeed, got: %v", err)
	}
}

func TestRateLimiter(t *testing.T) {
	cfg := makeTestConfig()
	cfg.Auth.Clients[0].HMACSecret = ""
	cfg.Auth.Clients[0].RateLimitRPM = 2 // burst=2
	a := NewAuthenticator(cfg, nil)
	now := time.Unix(1700000000, 0)
	a.nowFn = func() time.Time { return now }
	a.Reload(cfg)

	req := httptest.NewRequest(http.MethodPost, "/v1/fetch", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)

	if _, err := a.Authenticate(context.Background(), req, nil, AuthenticateOptions{}); err != nil {
		t.Fatalf("1st request should pass: %v", err)
	}
	if _, err := a.Authenticate(context.Background(), req, nil, AuthenticateOptions{}); err != nil {
		t.Fatalf("2nd request should pass: %v", err)
	}
	_, err := a.Authenticate(context.Background(), req, nil, AuthenticateOptions{})
	assertAuthCode(t, err, CodeRateLimitExceeded)

	// Advance clock by 31s -> 1 token refilled.
	now = now.Add(31 * time.Second)
	if _, err := a.Authenticate(context.Background(), req, nil, AuthenticateOptions{}); err != nil {
		t.Fatalf("request after refill should pass: %v", err)
	}
}

func TestCFAccessJWTVerification(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "test-kid-1"
	const aud = "aud-tag-12345"

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/access/certs" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		jwk := jwksDocument{
			Keys: []jwkKey{
				{
					Kid: kid,
					Kty: "RSA",
					N:   base64.RawURLEncoding.EncodeToString(privKey.N.Bytes()),
					E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privKey.E)).Bytes()),
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwk)
	}))
	defer jwksSrv.Close()

	signJWT := func(claims map[string]any) string {
		hJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": kid, "typ": "JWT"})
		pJSON, _ := json.Marshal(claims)
		signingInput := base64.RawURLEncoding.EncodeToString(hJSON) + "." + base64.RawURLEncoding.EncodeToString(pJSON)
		digest := sha256.Sum256([]byte(signingInput))
		sig, err := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	verifier := NewCFAccessVerifier(jwksSrv.URL, aud, 5*time.Minute, jwksSrv.Client())

	validToken := signJWT(map[string]any{
		"iss": jwksSrv.URL,
		"aud": []string{aud},
		"exp": time.Now().Add(5 * time.Minute).Unix(),
		"nbf": time.Now().Add(-1 * time.Minute).Unix(),
	})
	if err := verifier.Verify(context.Background(), validToken); err != nil {
		t.Fatalf("expected valid CF Access JWT, got: %v", err)
	}

	wrongAudToken := signJWT(map[string]any{
		"iss": jwksSrv.URL,
		"aud": []string{"wrong-aud"},
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	})
	if err := verifier.Verify(context.Background(), wrongAudToken); err == nil {
		t.Fatal("expected wrong audience JWT to be rejected")
	}

	expiredToken := signJWT(map[string]any{
		"iss": jwksSrv.URL,
		"aud": []string{aud},
		"exp": time.Now().Add(-5 * time.Minute).Unix(),
	})
	if err := verifier.Verify(context.Background(), expiredToken); err == nil {
		t.Fatal("expected expired JWT to be rejected")
	}
}

func assertAuthCode(t *testing.T, err error, want ErrorCode) {
	t.Helper()
	var ae *AuthError
	if !errors.As(err, &ae) {
		t.Fatalf("expected AuthError(%s), got %v", want, err)
	}
	if ae.Code != want {
		t.Fatalf("expected error code %s, got %s (%s)", want, ae.Code, ae.Detail)
	}
}
