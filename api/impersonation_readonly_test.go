package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/senthilnasa/mailvex/core/domain"
)

func doJSON(t *testing.T, srv *Server, ts *httptest.Server, method, path, userID, tenantID string, body any) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, ts.URL+path, rd)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+sessionFor(t, srv, userID))
	req.Header.Set("X-Tenant-ID", tenantID)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(out)
}

func TestReadOnlyImpersonationBlocksChanges(t *testing.T) {
	srv, repo, orgID, _, adminID := setupTestServerForSSO(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	_ = repo.CreateTenant(context.Background(), &domain.Tenant{ID: "tenant_cust", OrganizationID: orgID, Name: "Customer", Slug: "customer", Environment: "live", Status: "active"})

	code, body := doJSON(t, srv, ts, "POST", "/v1/admin/impersonate", adminID, "tenant_cust", map[string]any{
		"target_tenant_id": "tenant_cust", "reason": "Checking bounces", "access_type": "read_only",
	})
	if code != http.StatusCreated {
		t.Fatalf("start: %d %s", code, body)
	}
	var started struct {
		Session domain.ImpersonationSession `json:"session"`
	}
	_ = json.Unmarshal([]byte(body), &started)

	newKey := map[string]any{"name": "k", "scopes": []string{"send.email"}}
	if code, body := doJSON(t, srv, ts, "POST", "/v1/api-keys", adminID, "tenant_cust", newKey); code != http.StatusForbidden || !strings.Contains(body, "impersonation_read_only") {
		t.Fatalf("read-only impersonation created an API key: %d %s", code, body)
	}
	if code, body := doJSON(t, srv, ts, "GET", "/v1/api-keys", adminID, "tenant_cust", nil); code != http.StatusOK {
		t.Fatalf("read-only impersonation could not read: %d %s", code, body)
	}

	if code, body := doJSON(t, srv, ts, "POST", "/v1/admin/impersonate/exit", adminID, "tenant_cust", map[string]any{"session_id": started.Session.ID}); code != http.StatusOK {
		t.Fatalf("exit: %d %s", code, body)
	}
	if code, body := doJSON(t, srv, ts, "POST", "/v1/api-keys", adminID, "tenant_cust", newKey); code == http.StatusForbidden {
		t.Fatalf("ended session still applied: %d %s", code, body)
	}
}

func TestImpersonationSessionEndedOnlyByItsAdmin(t *testing.T) {
	srv, repo, orgID, _, adminID := setupTestServerForSSO(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	ctx := context.Background()
	_ = repo.CreateTenant(ctx, &domain.Tenant{ID: "tenant_cust", OrganizationID: orgID, Name: "Customer", Slug: "customer", Environment: "live", Status: "active"})
	_ = repo.CreateUser(ctx, &domain.User{ID: "usr_other_admin", OrganizationID: orgID, Email: "other@mailvex.io", Status: "active", IsPlatformAdmin: true})

	_, body := doJSON(t, srv, ts, "POST", "/v1/admin/impersonate", adminID, "tenant_cust", map[string]any{"target_tenant_id": "tenant_cust", "reason": "x", "access_type": "read_only"})
	var started struct {
		Session domain.ImpersonationSession `json:"session"`
	}
	_ = json.Unmarshal([]byte(body), &started)

	if code, _ := doJSON(t, srv, ts, "POST", "/v1/admin/impersonate/exit", "usr_other_admin", "tenant_cust", map[string]any{"session_id": started.Session.ID}); code == http.StatusOK {
		t.Fatal("another admin ended someone else's impersonation session")
	}
	if s, err := repo.GetActiveImpersonationSession(ctx, adminID, "tenant_cust"); err != nil || s == nil {
		t.Fatal("session was ended by another admin")
	}
}
