package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/senthilnasa/mailvex/api/middleware"
	"github.com/senthilnasa/mailvex/core/crypto"
	"github.com/senthilnasa/mailvex/core/domain"
)

// A user ID is public (API responses, audit logs): on its own it must not sign anyone in.
func TestUserIDAloneIsNotASignIn(t *testing.T) {
	server, _, _, tenantID, userID := setupPhase4TestEnvironment(t)

	header := httptest.NewRequest("GET", "/v1/api-keys", nil)
	header.Header.Set("X-User-ID", userID)
	header.Header.Set("X-Tenant-ID", tenantID)
	query := httptest.NewRequest("GET", "/v1/api-keys?user_id="+userID+"&tenant_id="+tenantID, nil)
	forged := httptest.NewRequest("GET", "/v1/api-keys", nil)
	forged.Header.Set("Authorization", "Bearer mvx_sess_made-up")
	forged.Header.Set("X-Tenant-ID", tenantID)

	for name, req := range map[string]*http.Request{"header": header, "query": query, "made-up token": forged} {
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s: got %d, want 401 (%s)", name, w.Code, w.Body.String())
		}
	}
}

func signIn(t *testing.T, server *Server, email, password string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", "/v1/auth/login", strings.NewReader(`{"email":"`+email+`","password":"`+password+`"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	server.Handler().ServeHTTP(w, req)
	return w
}

func TestSignInSessionCookieAndSignOut(t *testing.T) {
	server, repo, orgID, tenantID, _ := setupPhase4TestEnvironment(t)
	ctx := context.Background()
	hash, _ := crypto.HashPassword("A-long-enough-password")
	_ = repo.CreateUser(ctx, &domain.User{ID: "user_login", OrganizationID: orgID, Email: "login@example.com", PasswordHash: hash, Status: "active", CreatedAt: time.Now().UTC()})
	_ = repo.AddTenantMembership(ctx, &domain.TenantMembership{ID: "mem_login", TenantID: tenantID, UserID: "user_login", RoleID: "role_tenant_owner", CreatedAt: time.Now().UTC()})

	w := signIn(t, server, "login@example.com", "A-long-enough-password")
	if w.Code != http.StatusOK {
		t.Fatalf("sign-in: %d %s", w.Code, w.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == middleware.SessionCookieName {
			cookie = c
		}
	}
	if cookie == nil || cookie.Value == "" || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("no HttpOnly, SameSite=Strict session cookie: %+v", cookie)
	}
	var body struct {
		SessionToken string `json:"session_token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if !strings.HasPrefix(body.SessionToken, crypto.SessionTokenPrefix) {
		t.Fatalf("no session token for scripts: %s", w.Body.String())
	}

	// The cookie (console) and the Bearer token (scripts) both work.
	me := httptest.NewRequest("GET", "/v1/auth/me", nil)
	me.AddCookie(cookie)
	if w := serve(server, me); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "login@example.com") {
		t.Fatalf("cookie session refused: %d %s", w.Code, w.Body.String())
	}
	me = httptest.NewRequest("GET", "/v1/auth/me", nil)
	me.Header.Set("Authorization", "Bearer "+body.SessionToken)
	if w := serve(server, me); w.Code != http.StatusOK {
		t.Fatalf("bearer session refused: %d", w.Code)
	}

	// A change sent from another site with the cookie is refused.
	cross := httptest.NewRequest("POST", "/v1/auth/logout", nil)
	cross.AddCookie(cookie)
	cross.Header.Set("Sec-Fetch-Site", "cross-site")
	if w := serve(server, cross); w.Code != http.StatusForbidden {
		t.Fatalf("cross-site request with the cookie was accepted: %d", w.Code)
	}
	oldBrowser := httptest.NewRequest("POST", "/v1/auth/logout", nil)
	oldBrowser.AddCookie(cookie)
	oldBrowser.Header.Set("Origin", "https://evil.example")
	if w := serve(server, oldBrowser); w.Code != http.StatusForbidden {
		t.Fatalf("request from another origin with the cookie was accepted: %d", w.Code)
	}

	// Signing out ends the session.
	out := httptest.NewRequest("POST", "/v1/auth/logout", nil)
	out.AddCookie(cookie)
	out.Header.Set("Sec-Fetch-Site", "same-origin")
	if w := serve(server, out); w.Code != http.StatusNoContent {
		t.Fatalf("sign-out: %d %s", w.Code, w.Body.String())
	}
	me = httptest.NewRequest("GET", "/v1/auth/me", nil)
	me.AddCookie(cookie)
	if w := serve(server, me); w.Code != http.StatusUnauthorized {
		t.Fatalf("session still works after sign-out: %d", w.Code)
	}
}

func TestPublishedDefaultPasswordIsRefused(t *testing.T) {
	server, repo, orgID, _, _ := setupPhase4TestEnvironment(t)
	hash, _ := crypto.HashPassword("Password123!")
	_ = repo.CreateUser(context.Background(), &domain.User{ID: "user_default", OrganizationID: orgID, Email: "erpadmin@example.com", PasswordHash: hash, Status: "active", IsPlatformAdmin: true})

	if w := signIn(t, server, "erpadmin@example.com", "Password123!"); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "default_password_blocked") {
		t.Fatalf("sign-in with the published default password: %d %s", w.Code, w.Body.String())
	}
}

func TestDisabledUserSessionStops(t *testing.T) {
	server, repo, orgID, tenantID, _ := setupPhase4TestEnvironment(t)
	_ = repo.CreateUser(context.Background(), &domain.User{ID: "user_off", OrganizationID: orgID, Email: "off@example.com", Status: "disabled"})
	token := sessionFor(t, server, "user_off")

	req := httptest.NewRequest("GET", "/v1/api-keys", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Tenant-ID", tenantID)
	if w := serve(server, req); w.Code != http.StatusUnauthorized {
		t.Fatalf("a disabled user's session still works: %d", w.Code)
	}
}

func serve(server *Server, req *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	server.Handler().ServeHTTP(w, req)
	return w
}
