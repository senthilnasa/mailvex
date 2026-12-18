package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRetryMessageEndpoint(t *testing.T) {
	server, repo, _, tenantID, userID := setupPhase4TestEnvironment(t)
	ctx := context.Background()

	post := func(path, tenant string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+sessionFor(t, server, userID))
		req.Header.Set("X-Tenant-ID", tenant)
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, req)
		return w
	}

	req := httptest.NewRequest("POST", "/v1/email", strings.NewReader(`{"from":"noreply@example.com","to":["someone@gmail.com"],"subject":"Receipt","text":"x"}`))
	req.Header.Set("Authorization", "Bearer "+sessionFor(t, server, userID))
	req.Header.Set("X-Tenant-ID", tenantID)
	w := httptest.NewRecorder()
	server.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("send failed: %d %s", w.Code, w.Body.String())
	}
	var sent struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &sent)

	// Defer the recipient as the worker would after a 421.
	rcpts, _ := repo.GetMessageRecipients(ctx, tenantID, sent.ID)
	later := time.Now().Add(2 * time.Hour)
	reason := "421 4.7.23 no PTR"
	_ = repo.UpdateRecipientDelivery(ctx, rcpts[0].ID, "deferred", 1, nil, &reason, nil, nil, &later, nil)

	w = post("/v1/messages/"+sent.ID+"/retry", tenantID)
	if w.Code != http.StatusOK {
		t.Fatalf("retry: %d %s", w.Code, w.Body.String())
	}
	var got struct {
		Requeued int `json:"requeued"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if got.Requeued != 1 {
		t.Fatalf("want 1 recipient requeued, got %s", w.Body.String())
	}
	rcpts, _ = repo.GetMessageRecipients(ctx, tenantID, sent.ID)
	if rcpts[0].Status != "queued" || rcpts[0].NextAttemptAt != nil {
		t.Fatalf("recipient must be due now, got %s %v", rcpts[0].Status, rcpts[0].NextAttemptAt)
	}
	events, _ := repo.GetMessageEvents(ctx, tenantID, sent.ID)
	found := false
	for _, e := range events {
		if e.Type == "message.retry_requested" {
			found = json.Valid([]byte(e.Data))
		}
	}
	if !found {
		t.Fatal("want a message.retry_requested event with valid data")
	}

	// Delivered: nothing left to retry.
	now := time.Now()
	_ = repo.UpdateRecipientDelivery(ctx, rcpts[0].ID, "delivered", 2, nil, nil, &now, nil, nil, nil)
	if w = post("/v1/messages/"+sent.ID+"/retry", tenantID); w.Code != http.StatusConflict {
		t.Fatalf("delivered message: want 409, got %d %s", w.Code, w.Body.String())
	}

	if w = post("/v1/messages/msg_missing/retry", tenantID); w.Code != http.StatusNotFound {
		t.Fatalf("unknown message: want 404, got %d", w.Code)
	}
}
