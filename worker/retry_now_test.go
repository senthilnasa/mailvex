package worker

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/senthilnasa/mailvex/core"
	"github.com/senthilnasa/mailvex/core/repository"
)

// A deferred message waits for its scheduled retry; Retry (RequeueMessage) makes it go now.
func TestRequeueSendsDeferredMessageNow(t *testing.T) {
	repo, store, w, mockServer := setupTestEnvironment(t)
	defer mockServer.close()
	ctx := context.Background()

	mockServer.mu.Lock()
	mockServer.response = "421 4.7.23 The IP address sending this message does not have a PTR record"
	mockServer.mu.Unlock()

	res, err := core.NewIngestionEngine(repo, store).Ingest(ctx, &core.IngestRequest{
		TenantID: "t_1", Source: "api", FromAddress: "noreply@example.com",
		To: []string{"someone@gmail.com"}, Subject: "Payment received", BodyText: "Receipt",
	})
	if err != nil {
		t.Fatal(err)
	}
	rcptID := res.RecipientIDs[0]

	if _, err := w.ProcessOutboxBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	rcpt, _ := repo.GetRecipient(ctx, rcptID)
	if rcpt.Status != "deferred" || rcpt.NextAttemptAt == nil || !rcpt.NextAttemptAt.After(time.Now()) {
		t.Fatalf("want deferred to a later time, got %s %v", rcpt.Status, rcpt.NextAttemptAt)
	}

	// The receiving side is fixed (e.g. the relay is on), but the recipient still waits.
	mockServer.mu.Lock()
	mockServer.response = "250 2.0.0 OK"
	mockServer.mu.Unlock()
	_, _ = w.ProcessOutboxBatch(ctx, 10)
	if rcpt, _ = repo.GetRecipient(ctx, rcptID); rcpt.Status != "deferred" {
		t.Fatalf("without Retry the recipient must wait for its schedule, got %s", rcpt.Status)
	}

	n, err := repo.RequeueMessage(ctx, "t_1", res.MessageID)
	if err != nil || n != 1 {
		t.Fatalf("RequeueMessage = %d, %v; want 1", n, err)
	}
	if _, err := w.ProcessOutboxBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if rcpt, _ = repo.GetRecipient(ctx, rcptID); rcpt.Status != "delivered" {
		t.Fatalf("after Retry the message must go on the next pass, got %s", rcpt.Status)
	}
}

// A failed message has no active outbox item left; Retry must give it one.
func TestRequeueRevivesFailedMessage(t *testing.T) {
	repo, store, w, mockServer := setupTestEnvironment(t)
	defer mockServer.close()
	ctx := context.Background()

	res, err := core.NewIngestionEngine(repo, store).Ingest(ctx, &core.IngestRequest{
		TenantID: "t_1", Source: "api", FromAddress: "noreply@example.com",
		To: []string{"someone@gmail.com"}, Subject: "Retries ran out", BodyText: "x",
	})
	if err != nil {
		t.Fatal(err)
	}
	rcptID := res.RecipientIDs[0]
	resp := "421 try later"
	if err := repo.UpdateRecipientDelivery(ctx, rcptID, "failed", 6, nil, &resp, nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	pending, _ := repo.ListPendingOutbox(ctx, 0)
	for _, it := range pending {
		_ = repo.MarkOutboxPublished(ctx, it.ID)
	}

	if n, err := repo.RequeueMessage(ctx, "t_1", res.MessageID); err != nil || n != 1 {
		t.Fatalf("RequeueMessage = %d, %v; want 1", n, err)
	}
	if pending, _ = repo.ListPendingOutbox(ctx, 0); len(pending) != 1 {
		t.Fatalf("want one active outbox item after Retry, got %d", len(pending))
	}
	if _, err := w.ProcessOutboxBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if rcpt, _ := repo.GetRecipient(ctx, rcptID); rcpt.Status != "delivered" {
		t.Fatalf("want delivered after Retry, got %s", rcpt.Status)
	}
}

func TestRequeueLeavesFinishedAndForeignMessagesAlone(t *testing.T) {
	repo, store, w, mockServer := setupTestEnvironment(t)
	defer mockServer.close()
	ctx := context.Background()

	res, err := core.NewIngestionEngine(repo, store).Ingest(ctx, &core.IngestRequest{
		TenantID: "t_1", Source: "api", FromAddress: "noreply@example.com",
		To: []string{"someone@gmail.com"}, Subject: "Delivered", BodyText: "x",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.ProcessOutboxBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}

	if n, err := repo.RequeueMessage(ctx, "t_1", res.MessageID); err != nil || n != 0 {
		t.Fatalf("a delivered message has nothing to retry: got %d, %v", n, err)
	}
	if pending, _ := repo.ListPendingOutbox(ctx, 0); len(pending) != 0 {
		t.Fatalf("nothing to retry must not queue work, got %d items", len(pending))
	}
	if _, err := repo.RequeueMessage(ctx, "t_other", res.MessageID); !errors.Is(err, repository.ErrCrossTenant) {
		t.Fatalf("another tenant's message: want ErrCrossTenant, got %v", err)
	}
	if _, err := repo.RequeueMessage(ctx, "t_1", "msg_missing"); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("unknown message: want ErrNotFound, got %v", err)
	}

	msg, _ := repo.GetMessageByID(ctx, "t_1", res.MessageID)
	past := time.Now().Add(-time.Minute)
	msg.ExpiresAt = &past
	if _, err := repo.RequeueMessage(ctx, "t_1", res.MessageID); !errors.Is(err, repository.ErrMessageExpired) {
		t.Fatalf("expired message: want ErrMessageExpired, got %v", err)
	}
}
