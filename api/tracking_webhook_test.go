package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/senthilnasa/mailvex/core/domain"
	"github.com/senthilnasa/mailvex/core/webhooks"
)

// An open must reach the sender's webhook with the message's metadata, so the sender can match it.
func TestOpenPixelSendsWebhook(t *testing.T) {
	server, repo, engine, tenantID, _ := setupTrackingInboundTestEnv(t)
	ctx := context.Background()

	got := make(chan map[string]any, 2)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var v map[string]any
		_ = json.Unmarshal(body, &v)
		got <- v
	}))
	defer hook.Close()
	_ = repo.CreateWebhookEndpoint(ctx, &domain.WebhookEndpoint{ID: "we_o", TenantID: tenantID, URL: hook.URL, Events: []string{"message.opened"}, Secret: webhooks.GenerateSecret(), Status: "active", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()})

	past := time.Now().UTC().Add(-10 * time.Minute)
	_ = repo.SaveMessage(ctx,
		&domain.Message{ID: "msg_hook", TenantID: tenantID, Metadata: map[string]string{"krea_message": "01KREA"}, CreatedAt: past},
		[]*domain.MessageRecipient{{ID: "rcpt_hook", TenantID: tenantID, MessageID: "msg_hook", Address: "parent@example.com", Status: "delivered", DeliveredAt: &past, CreatedAt: past}},
		nil, nil)

	req := httptest.NewRequest(http.MethodGet, "/o/"+engine.SignOpenToken(tenantID, "msg_hook", "rcpt_hook"), nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36")
	req.RemoteAddr = "198.51.100.23:54321"
	w := httptest.NewRecorder()
	server.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("pixel status %d", w.Code)
	}

	select {
	case v := <-got:
		data, _ := v["data"].(map[string]any)
		meta, _ := data["metadata"].(map[string]any)
		if v["event"] != "message.opened" || data["message_id"] != "msg_hook" || meta["krea_message"] != "01KREA" || v["id"] == "" {
			t.Fatalf("unexpected webhook: %v", v)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no webhook for the open")
	}
}
