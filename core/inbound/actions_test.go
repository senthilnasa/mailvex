package inbound_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/senthilnasa/mailvex/core"
	"github.com/senthilnasa/mailvex/core/domain"
	"github.com/senthilnasa/mailvex/core/inbound"
	"github.com/senthilnasa/mailvex/core/repository"
	"github.com/senthilnasa/mailvex/core/storage"
)

func newActionEnv(t *testing.T) (context.Context, *repository.MemoryRepository, *storage.MemoryStorage, *inbound.InboundEngine) {
	t.Helper()
	ctx := context.Background()
	repo := repository.NewMemoryRepository()
	store := storage.NewMemoryStorage()
	_ = repo.CreateOrganization(ctx, &domain.Organization{ID: "org_in", Name: "O", Slug: "o", Status: "active", CreatedAt: time.Now().UTC()})
	_ = repo.CreateTenant(ctx, &domain.Tenant{ID: "ten_in", OrganizationID: "org_in", Name: "T", Slug: "t", Environment: "live", Status: "active", CreatedAt: time.Now().UTC()})
	if err := repo.CreateDomain(ctx, &domain.Domain{ID: "dom_in", TenantID: "ten_in", Name: "school.example", Status: "verified", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("domain: %v", err)
	}
	engine := inbound.NewInboundEngine(repo)
	engine.SetDelivery(store, core.NewIngestionEngine(repo, store), nil)
	engine.SetPoster(func(context.Context, string, []byte) error { return errors.New("no network in tests") })
	return ctx, repo, store, engine
}

func addRoute(t *testing.T, ctx context.Context, e *inbound.InboundEngine, id, pattern, action, target string) {
	t.Helper()
	r := &domain.InboundRoute{ID: id, TenantID: "ten_in", Priority: 1, MatchType: "exact", Pattern: pattern, Action: action, IsActive: true}
	if target != "" {
		r.ActionTarget = &target
	}
	if err := e.CreateRoute(ctx, r); err != nil {
		t.Fatalf("route: %v", err)
	}
}

func TestForwardRouteSendsFromTheRouteAddress(t *testing.T) {
	ctx, repo, store, engine := newActionEnv(t)
	addRoute(t, ctx, engine, "r_fwd", "admissions@school.example", "forward", "team@elsewhere.example")
	raw := []byte("From: parent@gmail.example\r\nTo: admissions@school.example\r\nSubject: Fees\r\n\r\nWhen are fees due?\r\n")

	msg, _, err := engine.ProcessInboundMessage(ctx, "ten_in", "parent@gmail.example", "admissions@school.example", "Fees", raw, "none", "none", "none", 0)
	if err != nil || msg.Status != "processed" {
		t.Fatalf("forward failed: %v status=%v", err, msg)
	}
	if msg.RawMIMERef == nil {
		t.Fatalf("raw message not stored")
	}
	if got, _ := store.Get(ctx, *msg.RawMIMERef); string(got) != string(raw) {
		t.Fatalf("stored raw message differs")
	}

	out, _ := repo.ListMessages(ctx, "ten_in", 10)
	if len(out) != 1 {
		t.Fatalf("expected 1 forwarded message, got %d", len(out))
	}
	fwd := out[0]
	if fwd.FromAddress != "admissions@school.example" || fwd.ReplyTo == nil || *fwd.ReplyTo != "parent@gmail.example" || !strings.HasPrefix(fwd.Subject, "Fwd: ") {
		t.Fatalf("forward has wrong sender/reply-to/subject: %+v", fwd)
	}
	rcpts, _ := repo.GetMessageRecipients(ctx, "ten_in", fwd.ID)
	if len(rcpts) != 1 || rcpts[0].Address != "team@elsewhere.example" {
		t.Fatalf("forward went to the wrong place: %+v", rcpts)
	}
	built, _ := store.Get(ctx, *fwd.RawMIMERef)
	if !strings.Contains(string(built), "original.eml") || !strings.Contains(string(built), inbound.ForwardedHeader) {
		t.Fatalf("forward lacks the original or the loop marker:\n%s", built)
	}
}

func TestForwardRouteDoesNotLoop(t *testing.T) {
	ctx, repo, _, engine := newActionEnv(t)
	addRoute(t, ctx, engine, "r_fwd", "admissions@school.example", "forward", "team@elsewhere.example")
	raw := []byte("From: admissions@school.example\r\nTo: admissions@school.example\r\n" + inbound.ForwardedHeader + ": admissions@school.example\r\nSubject: Fwd: x\r\n\r\nx\r\n")

	msg, _, _ := engine.ProcessInboundMessage(ctx, "ten_in", "admissions@school.example", "admissions@school.example", "Fwd: x", raw, "none", "none", "none", 0)
	if msg.Status != "failed" {
		t.Fatalf("an already-forwarded message was forwarded again (status %s)", msg.Status)
	}
	if out, _ := repo.ListMessages(ctx, "ten_in", 10); len(out) != 0 {
		t.Fatalf("loop guard let a forward out")
	}
}

func TestDiscardAndStoreOnlyRoutes(t *testing.T) {
	ctx, _, _, engine := newActionEnv(t)
	addRoute(t, ctx, engine, "r_drop", "noreply@school.example", "discard", "")
	addRoute(t, ctx, engine, "r_keep", "archive@school.example", "store_only", "")
	raw := []byte("From: a@b.example\r\nSubject: s\r\n\r\nbody\r\n")

	dropped, _, _ := engine.ProcessInboundMessage(ctx, "ten_in", "a@b.example", "noreply@school.example", "s", raw, "none", "none", "none", 0)
	if dropped.Status != "discarded" || dropped.RawMIMERef != nil {
		t.Fatalf("discard route kept the message: %+v", dropped)
	}
	kept, _, _ := engine.ProcessInboundMessage(ctx, "ten_in", "a@b.example", "archive@school.example", "s", raw, "none", "none", "none", 0)
	if kept.Status != "processed" || kept.RawMIMERef == nil {
		t.Fatalf("store_only route did not keep the message: %+v", kept)
	}
}

func TestWebhookRouteFailureIsRecorded(t *testing.T) {
	ctx, _, _, engine := newActionEnv(t)
	addRoute(t, ctx, engine, "r_hook", "help@school.example", "webhook", "https://hooks.example/inbound")
	msg, _, _ := engine.ProcessInboundMessage(ctx, "ten_in", "a@b.example", "help@school.example", "s", []byte("Subject: s\r\n\r\nx\r\n"), "none", "none", "none", 0)
	if msg.Status != "failed" {
		t.Fatalf("a webhook that could not be delivered was marked %s", msg.Status)
	}
}
