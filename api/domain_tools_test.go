package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/senthilnasa/mailvex/api/handlers"
	"github.com/senthilnasa/mailvex/core"
	"github.com/senthilnasa/mailvex/core/dns"
	"github.com/senthilnasa/mailvex/core/domain"
)

func callAPI(t *testing.T, s *Server, method, path, auth, tenantID, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if auth != "" { // a console session token or an API key
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	if tenantID != "" {
		req.Header.Set("X-Tenant-ID", tenantID)
	}
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	return w
}

func addMember(t *testing.T, ctx context.Context, s *Server, tenantID, id, email, role string) string {
	t.Helper()
	repo := s.repo
	_ = repo.CreateUser(ctx, &domain.User{ID: id, OrganizationID: "org", Email: email, Status: "active", CreatedAt: time.Now().UTC()})
	_ = repo.AddTenantMembership(ctx, &domain.TenantMembership{ID: "mem_" + id, TenantID: tenantID, UserID: id, RoleID: role, CreatedAt: time.Now().UTC()})
	return sessionFor(t, s, id)
}

func TestAPIKeyBoundToUserFollowsTheUser(t *testing.T) {
	server, repo, _, tenantID, userID := setupPhase4TestEnvironment(t)
	ctx := context.Background()
	devSess := addMember(t, ctx, server, tenantID, "user_dev", "dev@example.com", "developer")

	// A developer may not hand out more than their role holds.
	w := callAPI(t, server, "POST", "/v1/api-keys", devSess, tenantID, `{"name":"all","scopes":["*"]}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("developer minted a * key: %d %s", w.Code, w.Body.String())
	}
	// Nor make keys for someone else.
	w = callAPI(t, server, "POST", "/v1/api-keys", devSess, tenantID, `{"name":"x","scopes":["send.email"],"user_id":"`+userID+`"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("developer created a key for another user: %d %s", w.Code, w.Body.String())
	}

	// A key of their own, limited to one domain.
	w = callAPI(t, server, "POST", "/v1/api-keys", devSess, tenantID, `{"name":"mine","scopes":["send.email","messages.read"],"user_id":"me","allowed_domains":["Example.com"]}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create own key: %d %s", w.Code, w.Body.String())
	}
	var key map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &key)
	token, _ := key["token"].(string)
	if key["user_id"] != "user_dev" {
		t.Fatalf("key not bound to its creator: %v", key["user_id"])
	}

	// The list names the user.
	w = callAPI(t, server, "GET", "/v1/api-keys", sessionFor(t, server, userID), tenantID, "")
	if !strings.Contains(w.Body.String(), `"user_email":"dev@example.com"`) {
		t.Fatalf("key list should show the key's user: %s", w.Body.String())
	}

	// Works while the user does...
	if w := callAPI(t, server, "GET", "/v1/messages", token, "", ""); w.Code != http.StatusOK {
		t.Fatalf("bound key refused while user active: %d %s", w.Code, w.Body.String())
	}
	// ...and stops when the user is suspended.
	u, _ := repo.GetUserByID(ctx, "user_dev")
	u.Status = "suspended"
	if w := callAPI(t, server, "GET", "/v1/messages", token, "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("bound key still works for a suspended user: %d %s", w.Code, w.Body.String())
	}

	// Domains outside the tenant are refused.
	w = callAPI(t, server, "POST", "/v1/api-keys", sessionFor(t, server, userID), tenantID, `{"name":"bad","allowed_domains":["not-ours.com"]}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("key limited to a foreign domain was created: %d %s", w.Code, w.Body.String())
	}

	// The members list feeds the console's user picker.
	w = callAPI(t, server, "GET", "/v1/tenant/members", sessionFor(t, server, userID), tenantID, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "dev@example.com") {
		t.Fatalf("members: %d %s", w.Code, w.Body.String())
	}
}

func TestDomainTrackingDefaultsApplyToSMTPAndAPI(t *testing.T) {
	server, repo, _, tenantID, userID := setupPhase4TestEnvironment(t)
	ctx := context.Background()
	doms, _ := repo.ListDomains(ctx, tenantID)
	sess := sessionFor(t, server, userID)

	w := callAPI(t, server, "PATCH", "/v1/domains/"+doms[0].ID, sess, tenantID, `{"track_opens":true,"track_clicks":true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", w.Code, w.Body.String())
	}

	// SMTP submission carries no tracking flags: the domain's defaults apply.
	res, err := server.IngestEngine().IngestRawMIME(ctx, tenantID, "a@example.com", []string{"b@ext.test"},
		[]byte("From: a@example.com\r\nTo: b@ext.test\r\nSubject: s\r\nContent-Type: text/html\r\n\r\n<p>hi</p>"), nil, "")
	if err != nil {
		t.Fatalf("smtp ingest: %v", err)
	}
	msg, _ := repo.GetMessageByID(ctx, tenantID, res.MessageID)
	if !msg.TrackOpens || !msg.TrackClicks {
		t.Fatalf("SMTP mail should get the domain's tracking defaults: opens=%v clicks=%v", msg.TrackOpens, msg.TrackClicks)
	}

	// An API send can still turn it off.
	off := false
	res, err = server.IngestEngine().Ingest(ctx, &core.IngestRequest{TenantID: tenantID, Source: "api", FromAddress: "a@example.com", To: []string{"b@ext.test"}, Subject: "s", BodyText: "x", TrackOpens: &off})
	if err != nil {
		t.Fatalf("api ingest: %v", err)
	}
	msg, _ = repo.GetMessageByID(ctx, tenantID, res.MessageID)
	if msg.TrackOpens || !msg.TrackClicks {
		t.Fatalf("explicit track_opens=false not honoured, or clicks default lost: opens=%v clicks=%v", msg.TrackOpens, msg.TrackClicks)
	}
}

// fakeProvider is a DNS provider holding records in memory.
type fakeProvider struct{ records []dns.ProviderRecord }

func (f *fakeProvider) FindZone(_ context.Context, d string) (string, string, error) {
	return "z1", "example.com", nil
}
func (f *fakeProvider) ListRecords(_ context.Context, _ string, name string) ([]dns.ProviderRecord, error) {
	var out []dns.ProviderRecord
	for _, r := range f.records {
		if r.Name == name {
			out = append(out, r)
		}
	}
	return out, nil
}
func (f *fakeProvider) CreateRecord(_ context.Context, _ string, r dns.ProviderRecord) error {
	f.records = append(f.records, r)
	return nil
}
func (f *fakeProvider) UpdateRecord(_ context.Context, _ string, r dns.ProviderRecord) error {
	return nil
}

func TestDomainDNSExportImportAndPush(t *testing.T) {
	server, repo, _, tenantID, userID := setupPhase4TestEnvironment(t)
	ctx := context.Background()
	doms, _ := repo.ListDomains(ctx, tenantID)
	id := doms[0].ID
	sess := sessionFor(t, server, userID)

	// Export as a zone file.
	w := callAPI(t, server, "GET", "/v1/domains/"+id+"/dns/export?format=bind", sess, tenantID, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("export: %d %v", w.Code, w.Header())
	}
	zone := w.Body.String()
	if !strings.Contains(zone, "IN\tMX\t10 ") || !strings.Contains(zone, "_mailvex-verify.example.com.") {
		t.Fatalf("zone file incomplete:\n%s", zone)
	}

	// Import the export back: everything present and ready.
	body, _ := json.Marshal(map[string]string{"content": zone})
	w = callAPI(t, server, "POST", "/v1/domains/"+id+"/dns/import", sess, tenantID, string(body))
	var imp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &imp)
	if w.Code != http.StatusOK || imp["ready"] != true {
		t.Fatalf("import of own export not ready: %d %s", w.Code, w.Body.String())
	}

	// CSV and JSON exports.
	for _, f := range []string{"csv", "json"} {
		if w := callAPI(t, server, "GET", "/v1/domains/"+id+"/dns/export?format="+f, sess, tenantID, ""); w.Code != http.StatusOK || w.Body.Len() == 0 {
			t.Fatalf("export %s: %d", f, w.Code)
		}
	}

	// Push to a provider.
	fake := &fakeProvider{}
	prev := handlers.DNSProviderFactory
	handlers.DNSProviderFactory = func(id, token string) (dns.Provider, error) { return fake, nil }
	defer func() { handlers.DNSProviderFactory = prev }()

	w = callAPI(t, server, "POST", "/v1/domains/"+id+"/dns/push", sess, tenantID, `{"provider":"cloudflare","api_token":"t","dry_run":true}`)
	if w.Code != http.StatusOK || len(fake.records) != 0 {
		t.Fatalf("dry run: %d wrote %d (%s)", w.Code, len(fake.records), w.Body.String())
	}
	w = callAPI(t, server, "POST", "/v1/domains/"+id+"/dns/push", sess, tenantID, `{"provider":"cloudflare","api_token":"t"}`)
	if w.Code != http.StatusOK || len(fake.records) != 7 {
		t.Fatalf("push: %d created %d records (%s)", w.Code, len(fake.records), w.Body.String())
	}

	// A domain can be removed.
	if w := callAPI(t, server, "DELETE", "/v1/domains/"+id, sess, tenantID, ""); w.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	if _, err := repo.GetDomain(ctx, tenantID, id); err == nil {
		t.Fatal("domain still there after delete")
	}
}
