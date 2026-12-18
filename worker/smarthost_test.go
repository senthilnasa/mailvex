package worker

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/senthilnasa/mailvex/core"
	"github.com/senthilnasa/mailvex/core/domain"
)

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestSmartHostFromEnv(t *testing.T) {
	rel, _, err := SmartHostFromEnv(envOf(nil))
	if err != nil || rel != nil {
		t.Fatalf("no MVX_RELAY_HOST: want no relay, got %+v, %v", rel, err)
	}

	rel, pass, err := SmartHostFromEnv(envOf(map[string]string{"MVX_RELAY_HOST": "smtp-relay.gmail.com"}))
	if err != nil {
		t.Fatal(err)
	}
	if rel.Host != "smtp-relay.gmail.com" || rel.Port != 587 || rel.TLSMode != "starttls" || rel.AuthUser != nil || pass != "" {
		t.Fatalf("IP-authenticated relay defaults wrong: %+v", rel)
	}

	rel, _, err = SmartHostFromEnv(envOf(map[string]string{"MVX_RELAY_HOST": "smtp.example.com", "MVX_RELAY_TLS": "tls"}))
	if err != nil || rel.Port != 465 {
		t.Fatalf("implicit TLS should default to port 465: %+v, %v", rel, err)
	}

	rel, pass, err = SmartHostFromEnv(envOf(map[string]string{
		"MVX_RELAY_HOST": "smtp.example.com", "MVX_RELAY_PORT": "2525",
		"MVX_RELAY_USERNAME": "mailer", "MVX_RELAY_PASSWORD": "s3cret",
	}))
	if err != nil || rel.Port != 2525 || rel.AuthUser == nil || *rel.AuthUser != "mailer" || pass != "s3cret" {
		t.Fatalf("authenticated relay wrong: %+v, %q, %v", rel, pass, err)
	}
	if rel.AuthPassEncrypted != nil {
		t.Fatal("the password must stay out of the Relay record")
	}

	for name, env := range map[string]map[string]string{
		"bad tls":          {"MVX_RELAY_HOST": "smtp.example.com", "MVX_RELAY_TLS": "maybe"},
		"bad port":         {"MVX_RELAY_HOST": "smtp.example.com", "MVX_RELAY_PORT": "99999"},
		"host with port":   {"MVX_RELAY_HOST": "smtp.example.com:587"},
		"user no password": {"MVX_RELAY_HOST": "smtp.example.com", "MVX_RELAY_USERNAME": "mailer"},
		"password in clear": {"MVX_RELAY_HOST": "smtp.example.com", "MVX_RELAY_TLS": "none",
			"MVX_RELAY_USERNAME": "mailer", "MVX_RELAY_PASSWORD": "s3cret"},
	} {
		if _, _, err := SmartHostFromEnv(envOf(env)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func sendThroughSmartHost(t *testing.T, tlsMode string) (*mockSMTPServer, *domain.MessageRecipient, []*domain.MessageEvent) {
	t.Helper()
	repo, store, w, mockServer := setupTestEnvironment(t)
	t.Cleanup(mockServer.close)
	ctx := context.Background()

	// Direct delivery would go to an unreachable port: only the relay can deliver.
	w.cfg.DefaultPort = 1
	w.cfg.SmartHost = &domain.Relay{ID: "relay_env", Host: "127.0.0.1", Port: mockServer.port(), TLSMode: tlsMode, IsActive: true}

	res, err := core.NewIngestionEngine(repo, store).Ingest(ctx, &core.IngestRequest{
		TenantID:    "t_1",
		Source:      "api",
		FromAddress: "noreply@example.com",
		To:          []string{"someone@gmail.com"},
		Subject:     "Your sign-in code",
		BodyText:    "123456",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.ProcessRecipient(ctx, res.RecipientIDs[0]); err != nil {
		t.Fatal(err)
	}
	rcpt, _ := repo.GetRecipient(ctx, res.RecipientIDs[0])
	events, _ := repo.GetMessageEvents(ctx, "t_1", res.MessageID)
	return mockServer, rcpt, events
}

func TestSmartHostCarriesMailAndGreetsWithPlatformHost(t *testing.T) {
	mockServer, rcpt, events := sendThroughSmartHost(t, "none")
	if rcpt.Status != "delivered" {
		t.Fatalf("want delivered through the relay, got %s (%v)", rcpt.Status, rcpt.LastResponse)
	}
	mockServer.mu.Lock()
	defer mockServer.mu.Unlock()
	if mockServer.ehloSeen != "mailvex.example.com" {
		t.Fatalf("relay greeting must use the platform host, got %q", mockServer.ehloSeen)
	}
	if !strings.HasSuffix(mockServer.fromSeen, "example.com>") {
		t.Fatalf("envelope sender should stay the sending domain's return path, got %q", mockServer.fromSeen)
	}
	for _, e := range events {
		if e.Type == "message.sending" && !strings.Contains(e.Data, `"transport":"relay"`) {
			t.Fatalf("sending event should name the relay: %s", e.Data)
		}
	}
}

func TestSmartHostRequiresSTARTTLS(t *testing.T) {
	// The test server offers no STARTTLS: the message must wait, never go out in clear.
	mockServer, rcpt, events := sendThroughSmartHost(t, "starttls")
	if rcpt.Status != "deferred" {
		t.Fatalf("want deferred when the relay cannot do TLS, got %s", rcpt.Status)
	}
	if rcpt.LastResponse == nil || !strings.Contains(*rcpt.LastResponse, "relay TLS failed") {
		t.Fatalf("want a TLS failure reason, got %v", rcpt.LastResponse)
	}
	mockServer.mu.Lock()
	if len(mockServer.received) != 0 || mockServer.fromSeen != "" {
		t.Fatal("no mail may be sent to a relay that refused TLS")
	}
	mockServer.mu.Unlock()

	// SMTP replies carry quotes and newlines; event data must still be valid JSON.
	found := false
	for _, e := range events {
		if !json.Valid([]byte(e.Data)) {
			t.Fatalf("event %s has invalid JSON data: %s", e.Type, e.Data)
		}
		if e.Type == "message.deferred" {
			found = true
		}
	}
	if !found {
		t.Fatal("want a message.deferred event")
	}
}

func TestEventJSONEscapesSMTPReplies(t *testing.T) {
	reply := "421 \"4.7.23 [103.246.194.180] The IP address\n4.7.23 has no PTR record\""
	data := eventJSON(map[string]any{"attempt": 1, "reason": reply})
	var got map[string]any
	if err := json.Unmarshal([]byte(data), &got); err != nil {
		t.Fatalf("invalid JSON %s: %v", data, err)
	}
	if got["reason"] != reply {
		t.Fatalf("reason not preserved: %q", got["reason"])
	}
}
