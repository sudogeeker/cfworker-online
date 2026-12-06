package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	maxJWKSBytes          = 256 * 1024
	minForcedRefreshGap   = 30 * time.Second
	jwtClockSkewTolerance = 30 * time.Second
)

// CFAccessVerifier locally validates Cloudflare Access JWT assertions
// (Cf-Access-Jwt-Assertion) against the team's JWKS endpoint.
type CFAccessVerifier struct {
	teamDomain      string
	audienceTag     string
	certsURL        string
	refreshInterval time.Duration
	client          *http.Client
	nowFn           func() time.Time

	mu          sync.RWMutex
	keys        map[string]crypto.PublicKey
	lastFetched time.Time
}

// NewCFAccessVerifier constructs a Cloudflare Access JWT verifier.
func NewCFAccessVerifier(teamDomain, audienceTag string, refreshInterval time.Duration, client *http.Client) *CFAccessVerifier {
	domain := strings.TrimRight(strings.TrimSpace(teamDomain), "/")
	if refreshInterval <= 0 {
		refreshInterval = 15 * time.Minute
	}
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	return &CFAccessVerifier{
		teamDomain:      domain,
		audienceTag:     strings.TrimSpace(audienceTag),
		certsURL:        domain + "/cdn-cgi/access/certs",
		refreshInterval: refreshInterval,
		client:          client,
		nowFn:           time.Now,
		keys:            make(map[string]crypto.PublicKey),
	}
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type jwtClaims struct {
	Iss string      `json:"iss"`
	Aud audienceVal `json:"aud"`
	Exp int64       `json:"exp"`
	Nbf int64       `json:"nbf"`
	Iat int64       `json:"iat"`
	Sub string      `json:"sub"`
}

type audienceVal []string

func (a *audienceVal) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = []string{single}
		return nil
	}
	var multi []string
	if err := json.Unmarshal(data, &multi); err == nil {
		*a = multi
		return nil
	}
	return errors.New("invalid aud claim format")
}

// Verify validates the JWT signature, issuer, audience, and time bounds.
func (v *CFAccessVerifier) Verify(ctx context.Context, token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return errors.New("missing Cf-Access-Jwt-Assertion header")
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("malformed JWT structure")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("decode JWT header: %w", err)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return fmt.Errorf("parse JWT header: %w", err)
	}
	if hdr.Alg == "" || strings.EqualFold(hdr.Alg, "none") {
		return fmt.Errorf("disallowed JWT algorithm %q", hdr.Alg)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("decode JWT payload: %w", err)
	}
	var claims jwtClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return fmt.Errorf("parse JWT claims: %w", err)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("decode JWT signature: %w", err)
	}

	pubKey, err := v.getKey(ctx, hdr.Kid)
	if err != nil {
		return err
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	if err := verifyJWTSignature(hdr.Alg, pubKey, signingInput, sigBytes); err != nil {
		return err
	}

	// Verify issuer, audience, and timestamps.
	if strings.TrimRight(claims.Iss, "/") != v.teamDomain {
		return fmt.Errorf("JWT issuer mismatch: got %q", claims.Iss)
	}
	audMatched := false
	for _, a := range claims.Aud {
		if a == v.audienceTag {
			audMatched = true
			break
		}
	}
	if !audMatched {
		return errors.New("JWT audience does not contain configured audience_tag")
	}

	now := v.nowFn()
	if claims.Exp == 0 {
		return errors.New("JWT missing exp claim")
	}
	if now.After(time.Unix(claims.Exp, 0).Add(jwtClockSkewTolerance)) {
		return errors.New("JWT has expired")
	}
	if claims.Nbf != 0 && now.Before(time.Unix(claims.Nbf, 0).Add(-jwtClockSkewTolerance)) {
		return errors.New("JWT is not yet valid")
	}
	return nil
}

func (v *CFAccessVerifier) getKey(ctx context.Context, kid string) (crypto.PublicKey, error) {
	v.mu.RLock()
	key, ok := v.keys[kid]
	fresh := !v.lastFetched.IsZero() && v.nowFn().Sub(v.lastFetched) < v.refreshInterval
	canForceRefresh := v.lastFetched.IsZero() || v.nowFn().Sub(v.lastFetched) >= minForcedRefreshGap
	v.mu.RUnlock()

	if ok && fresh {
		return key, nil
	}
	if ok && !canForceRefresh {
		return key, nil
	}
	if !ok && !canForceRefresh {
		return nil, fmt.Errorf("unknown JWKS kid %q", kid)
	}

	if err := v.refreshJWKS(ctx); err != nil {
		if ok {
			// Keep serving valid cached key during transient JWKS fetch outage.
			return key, nil
		}
		return nil, fmt.Errorf("fetch Cloudflare Access JWKS: %w", err)
	}

	v.mu.RLock()
	key, ok = v.keys[kid]
	v.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("JWKS key %q not found", kid)
	}
	return key, nil
}

type jwksDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (v *CFAccessVerifier) refreshJWKS(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.certsURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := v.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS endpoint returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxJWKSBytes {
		return errors.New("JWKS response exceeds size limit")
	}

	var doc jwksDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("decode JWKS JSON: %w", err)
	}

	parsed := make(map[string]crypto.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kid == "" {
			continue
		}
		pub, err := parseJWK(k)
		if err != nil {
			continue
		}
		parsed[k.Kid] = pub
	}
	if len(parsed) == 0 {
		return errors.New("JWKS document contained no usable keys")
	}

	v.mu.Lock()
	v.keys = parsed
	v.lastFetched = v.nowFn()
	v.mu.Unlock()
	return nil
}

func parseJWK(k jwkKey) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		n := new(big.Int).SetBytes(nBytes)
		e := int(new(big.Int).SetBytes(eBytes).Int64())
		if e < 3 || n.BitLen() < 2048 {
			return nil, errors.New("weak or invalid RSA key")
		}
		return &rsa.PublicKey{N: n, E: e}, nil

	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported EC curve %q", k.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		if !curve.IsOnCurve(x, y) {
			return nil, errors.New("EC point is not on curve")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil

	default:
		return nil, fmt.Errorf("unsupported JWK key type %q", k.Kty)
	}
}

func verifyJWTSignature(alg string, pub crypto.PublicKey, signingInput, sig []byte) error {
	switch alg {
	case "RS256", "RS384", "RS512":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("JWT alg/key mismatch: expected RSA key")
		}
		var h crypto.Hash
		switch alg {
		case "RS256":
			h = crypto.SHA256
		case "RS384":
			h = crypto.SHA384
		case "RS512":
			h = crypto.SHA512
		}
		digest := sumHash(h, signingInput)
		if err := rsa.VerifyPKCS1v15(rsaPub, h, digest, sig); err != nil {
			return errors.New("invalid RSA JWT signature")
		}
		return nil

	case "ES256", "ES384", "ES512":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("JWT alg/key mismatch: expected ECDSA key")
		}
		var (
			h       crypto.Hash
			keySize int
		)
		switch alg {
		case "ES256":
			h, keySize = crypto.SHA256, 32
		case "ES384":
			h, keySize = crypto.SHA384, 48
		case "ES512":
			h, keySize = crypto.SHA512, 66
		}
		if len(sig) != 2*keySize {
			return errors.New("invalid ECDSA JWT signature length")
		}
		r := new(big.Int).SetBytes(sig[:keySize])
		s := new(big.Int).SetBytes(sig[keySize:])
		digest := sumHash(h, signingInput)
		if !ecdsa.Verify(ecPub, digest, r, s) {
			return errors.New("invalid ECDSA JWT signature")
		}
		return nil

	default:
		return fmt.Errorf("unsupported JWT algorithm %q", alg)
	}
}

func sumHash(h crypto.Hash, data []byte) []byte {
	var hasher hash.Hash
	switch h {
	case crypto.SHA256:
		hasher = sha256.New()
	case crypto.SHA384:
		hasher = sha512.New384()
	case crypto.SHA512:
		hasher = sha512.New()
	}
	_, _ = hasher.Write(data)
	return hasher.Sum(nil)
}
