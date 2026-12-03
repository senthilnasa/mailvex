package repository

import (
	"context"
	"testing"
	"time"

	"github.com/senthilnasa/mailvex/core/domain"
)

// One tenant's purge must never delete another tenant's events or delivery attempts.
func TestRetentionPurgeKeepsOtherTenantsData(t *testing.T) {
	ctx := context.Background()
	repo := NewMemoryRepository()
	old := time.Now().UTC().AddDate(0, 0, -200)

	for _, ten := range []string{"ten_a", "ten_b"} {
		_ = repo.AddMessageEvent(ctx, &domain.MessageEvent{ID: "evt_" + ten, TenantID: ten, MessageID: "msg_" + ten, Type: "message.delivered", OccurredAt: old, CreatedAt: old})
		_ = repo.RecordDeliveryAttempt(ctx, &domain.DeliveryAttempt{ID: "att_" + ten, TenantID: ten, RecipientID: "rcpt_" + ten, AttemptNo: 1, Outcome: "delivered", StartedAt: old, CreatedAt: old})
	}

	sum, err := repo.ExecuteRetentionPurge(ctx, "ten_a")
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if sum.PurgedEventsCount != 1 || sum.PurgedAttemptsCount != 1 {
		t.Fatalf("expected 1 event and 1 attempt purged for ten_a, got %d and %d", sum.PurgedEventsCount, sum.PurgedAttemptsCount)
	}

	if len(repo.events["msg_ten_b"]) != 1 {
		t.Errorf("ten_b's event was deleted by ten_a's purge")
	}
	kept := 0
	for _, a := range repo.deliveryAttempts {
		if a.TenantID == "ten_b" {
			kept++
		}
	}
	if kept != 1 {
		t.Errorf("ten_b's delivery attempt was deleted by ten_a's purge")
	}
}
