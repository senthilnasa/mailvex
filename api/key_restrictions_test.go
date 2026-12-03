package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAPIKeyAllowedDomainsAreEnforced(t *testing.T) {
	server, _, _, tenantID, userID := setupPhase4TestEnvironment(t)

	create := httptest.NewRequest("POST", "/v1/api-keys", strings.NewReader(`{"name":"Other only","scopes":["send.email"],"allowed_domains":["other.com"]}`))
	create.Header.Set("Authorization", "Bearer "+sessionFor(t, server, userID))
	create.Header.Set("X-Tenant-ID", tenantID)
	w := httptest.NewRecorder()
	server.Handler().ServeHTTP(w, create)
	var key map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &key)
	token, _ := key["token"].(string)
	if token == "" {
		t.Fatalf("no key created: %d %s", w.Code, w.Body.String())
	}

	send := httptest.NewRequest("POST", "/v1/email", strings.NewReader(`{"from":"noreply@example.com","to":["a@external.com"],"subject":"x","text":"x"}`))
	send.Header.Set("Authorization", "Bearer "+token)
	send.Header.Set("Content-Type", "application/json")
	ws := httptest.NewRecorder()
	server.Handler().ServeHTTP(ws, send)
	if ws.Code != http.StatusForbidden || !strings.Contains(ws.Body.String(), "sender_domain_not_allowed") {
		t.Fatalf("key limited to other.com sent from example.com: %d %s", ws.Code, ws.Body.String())
	}
}
