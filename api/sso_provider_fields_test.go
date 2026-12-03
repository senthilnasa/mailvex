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
)

func createSSOProvider(t *testing.T, srv *Server, ts *httptest.Server, userID, tenantID string, body map[string]any) (int, string) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", ts.URL+"/v1/auth/sso/providers", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+sessionFor(t, srv, userID))
	req.Header.Set("X-Tenant-ID", tenantID)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(out)
}

func TestSSOProviderKeepsSecretAndRefusesEnforce(t *testing.T) {
	srv, repo, orgID, tenantID, userID := setupTestServerForSSO(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	code, body := createSSOProvider(t, srv, ts, userID, tenantID, map[string]any{
		"org_id": orgID, "name": "Google", "provider_type": "oidc",
		"issuer_url": "https://accounts.google.com", "client_id": "cid", "client_secret": "very-secret-value",
	})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	if strings.Contains(body, "very-secret-value") {
		t.Fatalf("client secret returned in the response: %s", body)
	}
	providers, _ := repo.ListSSOProviders(context.Background(), orgID)
	if len(providers) != 1 || providers[0].ClientSecretEnc == "" || strings.Contains(providers[0].ClientSecretEnc, "very-secret-value") {
		t.Fatalf("client secret not stored encrypted: %+v", providers)
	}

	code, body = createSSOProvider(t, srv, ts, userID, tenantID, map[string]any{
		"org_id": orgID, "name": "Enforced", "provider_type": "oidc", "enforce_sso": true,
	})
	if code != http.StatusBadRequest || !strings.Contains(body, "enforce_sso_unavailable") {
		t.Fatalf("enforce_sso should be refused while SSO sign-in is unavailable: %d %s", code, body)
	}
}
