package auth

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
)

// Identity represents the authenticated caller extracted from middleware.
type Identity struct {
	Kind       string `json:"kind"`
	Email      string `json:"email,omitempty"`
	CommonName string `json:"common_name,omitempty"`
	Sub        string `json:"sub,omitempty"`
}

// Actor returns a human-readable identifier for audit logs and UI display.
func (id Identity) Actor() string {
	if id.Email != "" {
		return id.Email
	}
	if id.CommonName != "" {
		return id.CommonName
	}
	if id.Sub != "" {
		return id.Sub
	}
	if id.Kind != "" {
		return id.Kind
	}
	return "anonymous"
}

type contextKey struct{}

// IdentityFromContext retrieves the authenticated Identity from context, if present.
func IdentityFromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(contextKey{}).(Identity)
	return id, ok
}

// WithIdentity attaches an Identity to ctx.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, contextKey{}, id)
}

// Options configures the Access authentication middleware.
type Options struct {
	TeamDomain         string
	PolicyAUD          string
	AccessLocalDev     bool
	AllowServiceTokens bool
	BearerToken        string
	JWKSURL            string // Optional override for testing; defaults to <TeamDomain>/cdn-cgi/access/certs
}

// Verifier enforces Cloudflare Access JWT, Bearer token, or guarded local-dev access.
type Verifier struct {
	opts Options

	mu     sync.Mutex
	kf     keyfunc.Keyfunc
	kfCtx  context.Context
	cancel context.CancelFunc
}

// NewVerifier creates a Verifier. Call Close when shutting down.
func NewVerifier(opts Options) *Verifier {
	opts.TeamDomain = strings.TrimRight(strings.TrimSpace(opts.TeamDomain), "/")
	opts.PolicyAUD = strings.TrimSpace(opts.PolicyAUD)
	opts.BearerToken = strings.TrimSpace(opts.BearerToken)
	return &Verifier{opts: opts}
}

// Close releases background JWKS refresh goroutines if started.
func (v *Verifier) Close() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.cancel != nil {
		v.cancel()
		v.cancel = nil
		v.kf = nil
	}
}

// AuthSummary describes the active authentication posture without leaking secrets.
func (v *Verifier) AuthSummary() string {
	var modes []string
	if v.opts.TeamDomain != "" && v.opts.PolicyAUD != "" {
		modes = append(modes, "Cloudflare Access JWT")
	}
	if v.opts.BearerToken != "" {
		modes = append(modes, "Bearer Token")
	}
	if v.opts.AccessLocalDev {
		modes = append(modes, "Local Dev")
	}
	if len(modes) == 0 {
		return "Unconfigured (Locked)"
	}
	return strings.Join(modes, " + ")
}

// Middleware authenticates incoming HTTP requests, exempting GET /healthz.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}

		if v.isLocalDev(r) {
			ctx := WithIdentity(r.Context(), Identity{Kind: "local_dev", Sub: "local"})
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		if v.opts.BearerToken != "" {
			if token, ok := extractBearer(r.Header.Get("Authorization")); ok {
				if subtle.ConstantTimeCompare([]byte(token), []byte(v.opts.BearerToken)) == 1 {
					ctx := WithIdentity(r.Context(), Identity{Kind: "bearer", Sub: "bearer-token"})
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
				http.Error(w, "Forbidden: invalid bearer token", http.StatusForbidden)
				return
			}
		}

		if v.opts.TeamDomain != "" && v.opts.PolicyAUD != "" {
			token := strings.TrimSpace(r.Header.Get("Cf-Access-Jwt-Assertion"))
			if token == "" {
				http.Error(w, "Unauthorized: missing Cloudflare Access assertion", http.StatusUnauthorized)
				return
			}
			id, err := v.verifyAccessJWT(token)
			if err != nil {
				http.Error(w, "Forbidden: invalid Cloudflare Access assertion", http.StatusForbidden)
				return
			}
			ctx := WithIdentity(r.Context(), id)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		http.Error(w, "Service Unavailable: authentication is not configured", http.StatusServiceUnavailable)
	})
}

func (v *Verifier) isLocalDev(r *http.Request) bool {
	if !v.opts.AccessLocalDev {
		return false
	}
	// Never trust local dev when traffic passed through Cloudflare edge / tunnel.
	if strings.TrimSpace(r.Header.Get("Cf-Connecting-Ip")) != "" {
		return false
	}
	host := extractHostname(r.Host)
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func extractHostname(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return ""
	}
	if strings.HasPrefix(hostport, "[") {
		if h, _, err := net.SplitHostPort(hostport); err == nil {
			return strings.ToLower(h)
		}
		return strings.ToLower(strings.Trim(hostport, "[]"))
	}
	if strings.Count(hostport, ":") == 1 {
		if h, _, err := net.SplitHostPort(hostport); err == nil {
			return strings.ToLower(h)
		}
	}
	return strings.ToLower(hostport)
}

func extractBearer(header string) (string, bool) {
	if len(header) < 7 || !strings.EqualFold(header[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(header[7:])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func (v *Verifier) getKeyfunc() (keyfunc.Keyfunc, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.kf != nil {
		return v.kf, nil
	}
	jwksURL := v.opts.JWKSURL
	if jwksURL == "" {
		jwksURL = v.opts.TeamDomain + "/cdn-cgi/access/certs"
	}
	ctx, cancel := context.WithCancel(context.Background())
	kf, err := keyfunc.NewDefaultCtx(ctx, []string{jwksURL})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("init jwks keyfunc: %w", err)
	}
	v.kfCtx = ctx
	v.cancel = cancel
	v.kf = kf
	return kf, nil
}

type accessClaims struct {
	Email      string `json:"email"`
	CommonName string `json:"common_name"`
	jwt.RegisteredClaims
}

func (v *Verifier) verifyAccessJWT(tokenStr string) (Identity, error) {
	kf, err := v.getKeyfunc()
	if err != nil {
		return Identity{}, err
	}

	claims := &accessClaims{}
	token, err := jwt.ParseWithClaims(
		tokenStr,
		claims,
		kf.Keyfunc,
		jwt.WithIssuer(v.opts.TeamDomain),
		jwt.WithAudience(v.opts.PolicyAUD),
		jwt.WithValidMethods([]string{"RS256", "ES256"}),
	)
	if err != nil || !token.Valid {
		return Identity{}, fmt.Errorf("invalid token: %w", err)
	}

	if claims.Email != "" && claims.Subject != "" {
		return Identity{
			Kind:  "cf_user",
			Email: claims.Email,
			Sub:   claims.Subject,
		}, nil
	}
	if v.opts.AllowServiceTokens && claims.CommonName != "" {
		return Identity{
			Kind:       "cf_service_token",
			CommonName: claims.CommonName,
			Sub:        claims.Subject,
		}, nil
	}
	return Identity{}, fmt.Errorf("missing required identity claims")
}
