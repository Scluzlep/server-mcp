package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestMiddlewareLocalDevAndCFBypassGuard(t *testing.T) {
	v := NewVerifier(Options{AccessLocalDev: true})
	defer v.Close()

	h := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := IdentityFromContext(r.Context())
		_, _ = w.Write([]byte(id.Kind))
	}))

	// Localhost without Cf-Connecting-Ip allowed
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/mcp", nil)
	req.Host = "127.0.0.1:8787"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "local_dev" {
		t.Fatalf("expected 200 local_dev, got %d %q", rec.Code, rec.Body.String())
	}

	// Localhost WITH Cf-Connecting-Ip must NOT bypass auth
	reqTunnel := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/mcp", nil)
	reqTunnel.Host = "127.0.0.1:8787"
	reqTunnel.Header.Set("Cf-Connecting-Ip", "203.0.113.50")
	recTunnel := httptest.NewRecorder()
	h.ServeHTTP(recTunnel, reqTunnel)
	if recTunnel.Code == http.StatusOK {
		t.Fatalf("expected non-200 when Cf-Connecting-Ip is present, got 200")
	}

	// /healthz always open
	reqHealth := httptest.NewRequest(http.MethodGet, "http://example.com/healthz", nil)
	recHealth := httptest.NewRecorder()
	h.ServeHTTP(recHealth, reqHealth)
	if recHealth.Code != http.StatusOK {
		t.Fatalf("expected /healthz 200, got %d", recHealth.Code)
	}
}

func TestMiddlewareBearerFallback(t *testing.T) {
	v := NewVerifier(Options{BearerToken: "secret-test-token"})
	defer v.Close()

	h := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := IdentityFromContext(r.Context())
		_, _ = w.Write([]byte(id.Kind))
	}))

	reqBad := httptest.NewRequest(http.MethodGet, "http://example.com/mcp", nil)
	reqBad.Header.Set("Authorization", "Bearer wrong")
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", recBad.Code)
	}

	reqOK := httptest.NewRequest(http.MethodGet, "http://example.com/mcp", nil)
	reqOK.Header.Set("Authorization", "Bearer secret-test-token")
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK || recOK.Body.String() != "bearer" {
		t.Fatalf("expected 200 bearer, got %d %q", recOK.Code, recOK.Body.String())
	}
}

func TestMiddlewareCloudflareAccessJWKS(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	const kid = "test-kid-1"
	const teamDomain = "https://your-team.cloudflareaccess.com"
	const aud = "aud-test-123"

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := base64.RawURLEncoding.EncodeToString(priv.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"use": "sig",
				"alg": "RS256",
				"kid": kid,
				"n":   n,
				"e":   e,
			}},
		})
	}))
	defer jwksSrv.Close()

	v := NewVerifier(Options{
		TeamDomain:         teamDomain,
		PolicyAUD:          aud,
		AllowServiceTokens: true,
		JWKSURL:            jwksSrv.URL,
	})
	defer v.Close()

	h := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := IdentityFromContext(r.Context())
		_ = json.NewEncoder(w).Encode(id)
	}))

	signToken := func(claims jwt.MapClaims) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = kid
		s, err := tok.SignedString(priv)
		if err != nil {
			t.Fatalf("sign jwt: %v", err)
		}
		return s
	}

	// Missing assertion -> 401
	recMissing := httptest.NewRecorder()
	h.ServeHTTP(recMissing, httptest.NewRequest(http.MethodPost, "http://mcp.example.com/mcp", nil))
	if recMissing.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", recMissing.Code)
	}

	// Valid user JWT -> 200 cf_user
	userJWT := signToken(jwt.MapClaims{
		"iss":   teamDomain,
		"aud":   []string{aud},
		"sub":   "user-sub-1",
		"email": "admin@example.com",
		"exp":   time.Now().Add(5 * time.Minute).Unix(),
	})
	reqUser := httptest.NewRequest(http.MethodPost, "http://mcp.example.com/mcp", nil)
	reqUser.Header.Set("Cf-Access-Jwt-Assertion", userJWT)
	recUser := httptest.NewRecorder()
	h.ServeHTTP(recUser, reqUser)
	if recUser.Code != http.StatusOK {
		t.Fatalf("expected 200 for user JWT, got %d (%s)", recUser.Code, recUser.Body.String())
	}
	var gotUser Identity
	_ = json.Unmarshal(recUser.Body.Bytes(), &gotUser)
	if gotUser.Kind != "cf_user" || gotUser.Email != "admin@example.com" {
		t.Fatalf("unexpected user identity: %+v", gotUser)
	}

	// Valid Service Token JWT (common_name, no email) -> 200 cf_service_token
	svcJWT := signToken(jwt.MapClaims{
		"iss":         teamDomain,
		"aud":         []string{aud},
		"sub":         "",
		"common_name": "svc-client-id.access",
		"exp":         time.Now().Add(5 * time.Minute).Unix(),
	})
	reqSvc := httptest.NewRequest(http.MethodPost, "http://mcp.example.com/mcp", nil)
	reqSvc.Header.Set("Cf-Access-Jwt-Assertion", svcJWT)
	recSvc := httptest.NewRecorder()
	h.ServeHTTP(recSvc, reqSvc)
	if recSvc.Code != http.StatusOK {
		t.Fatalf("expected 200 for service token JWT, got %d (%s)", recSvc.Code, recSvc.Body.String())
	}
	var gotSvc Identity
	_ = json.Unmarshal(recSvc.Body.Bytes(), &gotSvc)
	if gotSvc.Kind != "cf_service_token" || gotSvc.CommonName != "svc-client-id.access" {
		t.Fatalf("unexpected service identity: %+v", gotSvc)
	}

	// Wrong AUD -> 403
	badAudJWT := signToken(jwt.MapClaims{
		"iss":   teamDomain,
		"aud":   []string{"wrong-aud"},
		"sub":   "user-sub-1",
		"email": "admin@example.com",
		"exp":   time.Now().Add(5 * time.Minute).Unix(),
	})
	reqBadAud := httptest.NewRequest(http.MethodPost, "http://mcp.example.com/mcp", nil)
	reqBadAud.Header.Set("Cf-Access-Jwt-Assertion", badAudJWT)
	recBadAud := httptest.NewRecorder()
	h.ServeHTTP(recBadAud, reqBadAud)
	if recBadAud.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong aud, got %d", recBadAud.Code)
	}
}
