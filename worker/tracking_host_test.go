package worker

import (
	"context"
	"testing"
	"time"

	"github.com/senthilnasa/mailvex/core/domain"
	"github.com/senthilnasa/mailvex/core/repository"
)

func TestTrackingLinksUseVerifiedCustomHost(t *testing.T) {
	repo := repository.NewMemoryRepository()
	ctx := context.Background()
	msg := &domain.Message{DomainID: "dom_1", FromAddress: "news@Example.com"}
	w := &DeliveryWorker{repo: repo, cfg: WorkerConfig{TrackingBaseURL: "https://mail.platform.net/t"}}

	if got := w.trackingBaseFor(ctx, msg); got != "https://mail.platform.net/t" {
		t.Fatalf("custom domains off: %q", got)
	}
	w.cfg.CustomTrackingDomains = true
	if got := w.trackingBaseFor(ctx, msg); got != "https://mail.platform.net/t" {
		t.Fatalf("unverified CNAME must not be used: %q", got)
	}
	_ = repo.SaveDNSRecords(ctx, "dom_1", []*domain.DNSRecord{{ID: "r", DomainID: "dom_1", RecordType: "CNAME",
		Name: "track.example.com", ExpectedValue: "track.mail.platform.net", Status: "pass", CreatedAt: time.Now()}})
	if got := w.trackingBaseFor(ctx, msg); got != "https://track.example.com/t" {
		t.Fatalf("verified CNAME: %q", got)
	}
	w.cfg.TrackingBaseURL = "http://localhost:8080"
	if got := w.trackingBaseFor(ctx, msg); got != "" {
		t.Fatalf("tracking must stay off without a public base URL: %q", got)
	}
}
