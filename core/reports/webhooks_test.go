package reports

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/senthilnasa/mailvex/core/crypto"
	"github.com/senthilnasa/mailvex/core/domain"
	"github.com/senthilnasa/mailvex/core/webhooks"
)

// A bounce report that arrives later must reach the sender's webhook, like a bounce during delivery.
func TestAsyncBounceIsSentToWebhooks(t *testing.T) {
	repo, processor, tenantID, msgID, rcptID := setupTestEnvironment()
	ctx := context.Background()

	got := make(chan map[string]any, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var v map[string]any
		_ = json.Unmarshal(body, &v)
		got <- v
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	_ = repo.CreateWebhookEndpoint(ctx, &domain.WebhookEndpoint{ID: "we_1", TenantID: tenantID, URL: srv.URL, Events: []string{"*"}, Secret: webhooks.GenerateSecret(), Status: "active", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()})
	processor.SetWebhookDispatcher(webhooks.NewDispatcher(repo, srv.Client()))

	verpToken := crypto.GenerateVERPToken(rcptID, processor.verpSecret)
	bounceAddr := fmt.Sprintf("bounce+%s@bounce.mailvex.local", verpToken)
	dsn := "From: MAILER-DAEMON@mta.remote.test\r\nTo: <" + bounceAddr + ">\r\nSubject: failure\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/report; report-type=delivery-status; boundary=\"b1\"\r\n\r\n" +
		"--b1\r\nContent-Type: text/plain\r\n\r\nfailed\r\n" +
		"--b1\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; mta.remote.test\r\n\r\n" +
		"Final-Recipient: rfc822; bounce-victim@recipient.test\r\nAction: failed\r\nStatus: 5.1.1\r\nDiagnostic-Code: smtp; 550 5.1.1 User unknown\r\n\r\n" +
		"--b1--\r\n"

	if _, err := processor.ProcessInboundDSN(ctx, []byte(dsn), bounceAddr); err != nil {
		t.Fatalf("process DSN: %v", err)
	}

	select {
	case v := <-got:
		if v["event"] != "message.bounced" {
			t.Fatalf("event = %v", v["event"])
		}
		data, _ := v["data"].(map[string]any)
		if data["message_id"] != msgID || data["bounce_type"] != "hard_bounce" || data["enhanced_code"] != "5.1.1" {
			t.Fatalf("unexpected webhook data: %v", data)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no webhook for the async bounce")
	}
}
