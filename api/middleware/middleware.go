package middleware

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/senthilnasa/mailvex/core/crypto"
	"github.com/senthilnasa/mailvex/core/domain"
	"github.com/senthilnasa/mailvex/core/repository"
)

type contextKey string

const (
	RequestIDKey            contextKey = "request_id"
	UserKey                 contextKey = "user"
	TenantIDKey             contextKey = "tenant_id"
	APIKeyKey               contextKey = "api_key"
	EnvironmentKey          contextKey = "environment"
	IsImpersonatingKey      contextKey = "is_impersonating"
	ImpersonatedTenantIDKey contextKey = "impersonated_tenant_id"
	ImpersonatorUserIDKey   contextKey = "impersonator_user_id"
	IsSupportRoleKey        contextKey = "is_support_role"
	SessionKey              contextKey = "user_session"
)

// SessionCookieName is the console's session cookie (HttpOnly; the token itself never reaches JavaScript).
const SessionCookieName = "mvx_session"

// sessionToken finds a console session token: a "Bearer mvx_sess_..." header (scripts) or the
// session cookie (the console). fromCookie says which, since only cookies need a cross-site check.
func sessionToken(r *http.Request) (token string, fromCookie bool) {
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer "+crypto.SessionTokenPrefix) {
		return strings.TrimPrefix(auth, "Bearer "), false
	}
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		return c.Value, true
	}
	return "", false
}

// sameOriginRequest rejects changes sent from another site with the console's cookie (CSRF).
// Browsers say where a request came from in Sec-Fetch-Site; older ones send Origin.
func sameOriginRequest(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin" || site == "none"
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	host := r.Host
	if fwd := r.Header.Get("X-Forwarded-Host"); fwd != "" {
		host = fwd
	}
	return strings.EqualFold(u.Host, host)
}

// RequestID adds a unique req_... identifier to each request context and response header
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := r.Header.Get("X-Request-ID")
		if reqID == "" {
			reqID = crypto.NewULID(crypto.PrefixRequest)
		}
		w.Header().Set("X-Request-ID", reqID)
		ctx := context.WithValue(r.Context(), RequestIDKey, reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// SecurityHeaders applies production HTTP security headers
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		next.ServeHTTP(w, r)
	})
}

// Recoverer catches unhandled panics and writes a clean JSON 500 error response
func Recoverer(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					if logger != nil {
						logger.Error("http_panic_recovered", "panic", fmt.Sprintf("%v", rec), "path", r.URL.Path)
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"error":{"code":"internal_error","message":"An unexpected error occurred during processing"}}`))
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// Logger logs each incoming HTTP request with timing and status
func Logger(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			wrapped := &responseWriterWrapper{ResponseWriter: w, statusCode: http.StatusOK}
			next.ServeHTTP(wrapped, r)

			reqID, _ := r.Context().Value(RequestIDKey).(string)
			logger.Info("http_request",
				"method", r.Method,
				"path", r.URL.Path,
				"status", wrapped.statusCode,
				"duration_ms", time.Since(start).Milliseconds(),
				"request_id", reqID,
				"remote_addr", r.RemoteAddr,
			)
		})
	}
}

type responseWriterWrapper struct {
	http.ResponseWriter
	statusCode int
}

func (rw *responseWriterWrapper) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

func isReadOnlyMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

// RequireAuth authenticates requests via either API Key Bearer token or User Session
func RequireAuth(repo repository.Repository) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")

			// Check for API Key Bearer token (mvx_live_... or mvx_test_...)
			if strings.HasPrefix(authHeader, "Bearer ") {
				token := strings.TrimPrefix(authHeader, "Bearer ")
				if strings.HasPrefix(token, "mvx_live_") || strings.HasPrefix(token, "mvx_test_") {
					hash := crypto.HashAPIKey(token)
					apiKey, err := repo.GetAPIKeyByHash(r.Context(), hash)
					if err != nil {
						http.Error(w, `{"error":{"code":"unauthorized","message":"Invalid, expired, or revoked API key"}}`, http.StatusUnauthorized)
						return
					}

					// Verify client IP if allowed_cidrs configured
					if len(apiKey.AllowedCIDRs) > 0 {
						clientHost, _, _ := net.SplitHostPort(r.RemoteAddr)
						if clientHost == "" {
							clientHost = r.RemoteAddr
						}
						clientIP := net.ParseIP(clientHost)
						allowed := false
						for _, cidr := range apiKey.AllowedCIDRs {
							_, ipNet, err := net.ParseCIDR(cidr)
							if err == nil && clientIP != nil && ipNet.Contains(clientIP) {
								allowed = true
								break
							}
						}
						if !allowed {
							http.Error(w, `{"error":{"code":"forbidden","message":"Client IP not allowed for this API key"}}`, http.StatusForbidden)
							return
						}
					}

					// A key bound to a user stops working once that user is suspended or leaves the tenant.
					if apiKey.UserID != nil && *apiKey.UserID != "" {
						if _, err := APIKeyOwnerPermissions(r.Context(), repo, apiKey); err != nil {
							http.Error(w, `{"error":{"code":"unauthorized","message":"The user this API key belongs to no longer has access to the tenant"}}`, http.StatusUnauthorized)
							return
						}
					}

					ctx := context.WithValue(r.Context(), APIKeyKey, apiKey)
					ctx = context.WithValue(ctx, TenantIDKey, apiKey.TenantID)
					ctx = context.WithValue(ctx, EnvironmentKey, apiKey.Environment)
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
			}

			// Otherwise a console session, issued at sign-in. A user ID on its own proves nothing.
			token, fromCookie := sessionToken(r)
			if token == "" {
				http.Error(w, `{"error":{"code":"unauthorized","message":"Authentication required"}}`, http.StatusUnauthorized)
				return
			}
			sess, err := repo.GetUserSessionByTokenHash(r.Context(), crypto.HashAPIKey(token))
			if err != nil {
				http.Error(w, `{"error":{"code":"unauthorized","message":"Session expired or signed out"}}`, http.StatusUnauthorized)
				return
			}
			if fromCookie && !isReadOnlyMethod(r.Method) && !sameOriginRequest(r) {
				http.Error(w, `{"error":{"code":"cross_site_request","message":"Request from another site refused"}}`, http.StatusForbidden)
				return
			}

			user, err := repo.GetUserByID(r.Context(), sess.UserID)
			if err != nil || (user.Status != "" && user.Status != "active") {
				http.Error(w, `{"error":{"code":"unauthorized","message":"Invalid user session"}}`, http.StatusUnauthorized)
				return
			}

			ctx := context.WithValue(r.Context(), UserKey, user)
			ctx = context.WithValue(ctx, SessionKey, sess)

			// Tenant context resolution
			tenantID := r.Header.Get("X-Tenant-ID")
			if tenantID == "" {
				tenantID = r.URL.Query().Get("tenant_id")
			}

			// Check for Platform Admin Impersonation header
			impersonateTenantID := r.Header.Get("X-Impersonate-Tenant-ID")
			if impersonateTenantID != "" {
				if !user.IsPlatformAdmin {
					http.Error(w, `{"error":{"code":"impersonation_forbidden","message":"Only platform administrators can impersonate tenants"}}`, http.StatusForbidden)
					return
				}
				reason := strings.TrimSpace(r.Header.Get("X-Impersonate-Reason"))
				if reason == "" {
					http.Error(w, `{"error":{"code":"impersonation_reason_required","message":"An explicit reason is required to impersonate a tenant"}}`, http.StatusBadRequest)
					return
				}
				targetTenant, err := repo.GetTenant(r.Context(), impersonateTenantID)
				if err != nil || targetTenant == nil {
					http.Error(w, `{"error":{"code":"tenant_not_found","message":"Target tenant not found"}}`, http.StatusNotFound)
					return
				}

				tenantID = impersonateTenantID
				w.Header().Set("X-Impersonating", "true")
				w.Header().Set("X-Impersonated-Tenant-ID", impersonateTenantID)
				ctx = context.WithValue(ctx, IsImpersonatingKey, true)
				ctx = context.WithValue(ctx, ImpersonatedTenantIDKey, impersonateTenantID)
				ctx = context.WithValue(ctx, ImpersonatorUserIDKey, user.ID)

				// Check support mode
				if strings.EqualFold(r.Header.Get("X-Support-Mode"), "true") {
					ctx = context.WithValue(ctx, IsSupportRoleKey, true)
				}

				// Record audit trail
				_ = repo.RecordAuditLog(r.Context(), &domain.AuditLog{
					ID:                 crypto.NewULID(crypto.PrefixAudit),
					TenantID:           &impersonateTenantID,
					ActorUserID:        &user.ID,
					ImpersonatorUserID: &user.ID,
					Action:             "admin.impersonated_request",
					ResourceType:       "tenant",
					ResourceID:         impersonateTenantID,
					Reason:             &reason,
					OccurredAt:         time.Now().UTC(),
				})
			} else if tenantID != "" {
				if !user.IsPlatformAdmin {
					mem, err := repo.GetTenantMembership(r.Context(), tenantID, user.ID)
					if err != nil {
						http.Error(w, `{"error":{"code":"cross_tenant_forbidden","message":"Not a member of this tenant"}}`, http.StatusForbidden)
						return
					}
					if mem != nil && mem.RoleID == "support" {
						ctx = context.WithValue(ctx, IsSupportRoleKey, true)
					}
				}
			}

			// A platform admin in a tenant they do not belong to is held to their impersonation
			// session: a read-only session may not change anything, and body masking comes from the
			// session rather than from a header. Starting or leaving a session is always allowed.
			if user.IsPlatformAdmin && tenantID != "" {
				if _, err := repo.GetTenantMembership(r.Context(), tenantID, user.ID); err != nil {
					if sess, err := repo.GetActiveImpersonationSession(r.Context(), user.ID, tenantID); err == nil && sess != nil {
						if sess.AccessType != "read_write" && !isReadOnlyMethod(r.Method) && !strings.HasPrefix(r.URL.Path, "/v1/admin/impersonate") {
							w.Header().Set("Content-Type", "application/json")
							w.WriteHeader(http.StatusForbidden)
							_, _ = w.Write([]byte(`{"error":{"code":"impersonation_read_only","message":"This impersonation session is read-only"}}`))
							return
						}
						if sess.IsSupportMasking {
							ctx = context.WithValue(ctx, IsSupportRoleKey, true)
						}
					}
				}
			}

			if tenantID != "" {
				ctx = context.WithValue(ctx, TenantIDKey, tenantID)
			}

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// APIKeyOwnerPermissions returns the permissions of the user a key is bound to in the key's
// tenant: nil for a platform admin (everything), an error when the user is gone, not active or
// no longer a member.
func APIKeyOwnerPermissions(ctx context.Context, repo repository.Repository, key *domain.APIKey) ([]string, error) {
	if key.UserID == nil || *key.UserID == "" {
		return nil, nil
	}
	user, err := repo.GetUserByID(ctx, *key.UserID)
	if err != nil || user == nil || (user.Status != "" && user.Status != "active") {
		return nil, fmt.Errorf("api key owner is not an active user")
	}
	if user.IsPlatformAdmin {
		return nil, nil
	}
	mem, err := repo.GetTenantMembership(ctx, key.TenantID, user.ID)
	if err != nil || mem == nil {
		return nil, fmt.Errorf("api key owner is not a member of the tenant")
	}
	perms, err := repo.GetRolePermissions(ctx, mem.RoleID)
	if err != nil {
		return nil, err
	}
	if perms == nil {
		perms = []string{}
	}
	return perms, nil
}

func hasPermission(perms []string, permission string) bool {
	for _, p := range perms {
		if p == permission || (permission == "messages.send" && p == "send.email") || (permission == "send.email" && p == "messages.send") {
			return true
		}
	}
	return false
}

// RequirePermission verifies the caller has the required permission / scope
func RequirePermission(repo repository.Repository, permission string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// 1. If API Key authenticated
			if apiKey, ok := r.Context().Value(APIKeyKey).(*domain.APIKey); ok && apiKey != nil {
				hasScope := false
				for _, s := range apiKey.Scopes {
					if s == "*" || s == permission || (permission == "messages.send" && s == "send.email") || (permission == "send.email" && s == "messages.send") {
						hasScope = true
						break
					}
				}
				if !hasScope {
					http.Error(w, `{"error":{"code":"forbidden","message":"API key lacks required scope"}}`, http.StatusForbidden)
					return
				}
				// A user's key can do no more than the user: scope and role must both allow it.
				if apiKey.UserID != nil && *apiKey.UserID != "" {
					perms, err := APIKeyOwnerPermissions(r.Context(), repo, apiKey)
					if err != nil || !(perms == nil || hasPermission(perms, permission)) {
						http.Error(w, `{"error":{"code":"forbidden","message":"The user this API key belongs to lacks this permission"}}`, http.StatusForbidden)
						return
					}
				}
				next.ServeHTTP(w, r)
				return
			}

			// 2. If User authenticated
			user, ok := r.Context().Value(UserKey).(*domain.User)
			if !ok || user == nil {
				http.Error(w, `{"error":{"code":"unauthorized","message":"Authentication required"}}`, http.StatusUnauthorized)
				return
			}

			if user.IsPlatformAdmin {
				next.ServeHTTP(w, r)
				return
			}

			tenantID, _ := r.Context().Value(TenantIDKey).(string)
			if tenantID == "" {
				http.Error(w, `{"error":{"code":"tenant_required","message":"Active tenant required for this operation"}}`, http.StatusBadRequest)
				return
			}

			membership, err := repo.GetTenantMembership(r.Context(), tenantID, user.ID)
			if err != nil {
				http.Error(w, `{"error":{"code":"forbidden","message":"No role in active tenant"}}`, http.StatusForbidden)
				return
			}

			perms, err := repo.GetRolePermissions(r.Context(), membership.RoleID)
			if err != nil {
				http.Error(w, `{"error":{"code":"forbidden","message":"Could not verify permissions"}}`, http.StatusForbidden)
				return
			}

			hasPerm := false
			for _, p := range perms {
				if p == permission {
					hasPerm = true
					break
				}
			}

			if !hasPerm {
				http.Error(w, `{"error":{"code":"forbidden","message":"Insufficient permissions"}}`, http.StatusForbidden)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
