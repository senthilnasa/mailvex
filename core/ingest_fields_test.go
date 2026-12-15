package core_test

import (
	"context"
	"testing"
	"time"

	"github.com/senthilnasa/mailvex/core"
	"github.com/senthilnasa/mailvex/core/domain"
	"github.com/senthilnasa/mailvex/core/repository"
	"github.com/senthilnasa/mailvex/core/storage"
)

func newIngestTestEnv(t *testing.T) (context.Context, *repository.MemoryRepository, *core.IngestionEngine) {
	t.Helper()
	ctx := context.Background()
	repo := repository.NewMemoryRepository()
	_ = repo.CreateOrganization(ctx, &domain.Organization{ID: "org_i", Name: "O", Slug: "o", Status: "active", CreatedAt: time.Now().UTC()})
	_ = repo.CreateTenant(ctx, &domain.Tenant{ID: "ten_i", OrganizationID: "org_i", Name: "T", Slug: "t", Environment: "live", Status: "active", CreatedAt: time.Now().UTC()})
	if err := repo.CreateDomain(ctx, &domain.Domain{ID: "dom_i", TenantID: "ten_i", Name: "example.org", Status: "verified", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("create domain: %v", err)
	}
	return ctx, repo, core.NewIngestionEngine(repo, storage.NewMemoryStorage())
}

func TestIngestHoldsScheduledMessageAndKeepsSettings(t *testing.T) {
	ctx, repo, engine := newIngestTestEnv(t)
	later := time.Now().UTC().Add(2 * time.Hour)
	on := true

	res, err := engine.Ingest(ctx, &core.IngestRequest{
		TenantID: "ten_i", Source: "api", FromAddress: "a@example.org", To: []string{"b@example.com"},
		Subject: "Later", BodyText: "x", ScheduledAt: &later,
		TrackOpens: &on, TrackClicks: &on, UnsubscribeURL: "https://crm.example.org/u/1",
	})
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if pending, _ := repo.ListPendingOutbox(ctx, 100); len(pending) != 0 {
		t.Fatalf("scheduled message was released to the queue early")
	}
	msg, _, _, err := repo.GetMessage(ctx, "ten_i", res.MessageID)
	if err != nil {
		t.Fatalf("get message: %v", err)
	}
	if msg.ScheduledAt == nil || !msg.ScheduledAt.Equal(later) {
		t.Errorf("ScheduledAt = %v, want %v", msg.ScheduledAt, later)
	}
	if !msg.TrackOpens || !msg.TrackClicks || msg.UnsubscribeURL == nil || *msg.UnsubscribeURL != "https://crm.example.org/u/1" {
		t.Errorf("tracking/unsubscribe settings not kept: %+v", msg)
	}

	if _, err := engine.Ingest(ctx, &core.IngestRequest{TenantID: "ten_i", Source: "api", FromAddress: "a@example.org", To: []string{"b@example.com"}, Subject: "Now", BodyText: "x"}); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if pending, _ := repo.ListPendingOutbox(ctx, 100); len(pending) != 1 {
		t.Fatalf("unscheduled message should be queued at once, got %d pending", len(pending))
	}
}

func TestIngestSendsOneCopyPerAddress(t *testing.T) {
	ctx, repo, engine := newIngestTestEnv(t)
	res, err := engine.Ingest(ctx, &core.IngestRequest{
		TenantID: "ten_i", Source: "api", FromAddress: "a@example.org",
		To: []string{"b@example.com", "B@Example.com"}, Cc: []string{"b@example.com", "c@example.com"},
		Subject: "x", BodyText: "x",
	})
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	rcpts, _ := repo.GetMessageRecipients(ctx, "ten_i", res.MessageID)
	if len(rcpts) != 2 {
		t.Fatalf("expected 2 recipients (b, c), got %d", len(rcpts))
	}
}

func TestSMTPIngestClassifiesEnvelopeRecipients(t *testing.T) {
	ctx, repo, engine := newIngestTestEnv(t)
	raw := []byte("From: a@example.org\r\nTo: b@example.com\r\nCc: c@example.com\r\nReply-To: r@example.org\r\nSubject: x\r\n\r\nhello\r\n")

	res, err := engine.IngestRawMIME(ctx, "ten_i", "a@example.org", []string{"b@example.com", "c@example.com", "hidden@example.com"}, raw, nil, "")
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	rcpts, _ := repo.GetMessageRecipients(ctx, "ten_i", res.MessageID)
	types := map[string]string{}
	for _, r := range rcpts {
		types[r.Address] = r.Type
	}
	want := map[string]string{"b@example.com": "to", "c@example.com": "cc", "hidden@example.com": "bcc"}
	if len(types) != len(want) {
		t.Fatalf("expected %d recipients, got %v", len(want), types)
	}
	for addr, typ := range want {
		if types[addr] != typ {
			t.Errorf("%s: type %q, want %q", addr, types[addr], typ)
		}
	}
	msg, _, _, _ := repo.GetMessage(ctx, "ten_i", res.MessageID)
	if msg.ReplyTo == nil || *msg.ReplyTo != "r@example.org" {
		t.Errorf("Reply-To not kept: %v", msg.ReplyTo)
	}

	// A message whose only recipient was Bcc'd is still a message.
	onlyBcc := []byte("From: a@example.org\r\nTo: list@example.org\r\nSubject: x\r\n\r\nhi\r\n")
	if _, err := engine.IngestRawMIME(ctx, "ten_i", "a@example.org", []string{"hidden@example.com"}, onlyBcc, nil, ""); err != nil {
		t.Fatalf("Bcc-only SMTP message rejected: %v", err)
	}
}
