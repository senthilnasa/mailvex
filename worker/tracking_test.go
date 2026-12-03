package worker

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/senthilnasa/mailvex/core/domain"
	"github.com/senthilnasa/mailvex/core/mime"
	"github.com/senthilnasa/mailvex/core/repository"
	"github.com/senthilnasa/mailvex/core/storage"
	"github.com/senthilnasa/mailvex/core/tracking"
)

func trackedMessage() []byte {
	return mime.Build(mime.BuildOptions{
		From: "admissions@example.org", To: "parent@example.com", Subject: "Hi",
		BodyText:    "See https://example.org/apply",
		BodyHTML:    `<html><body><a href="https://example.org/apply">Apply</a> <a href="mailto:x@example.org">mail</a></body></html>`,
		Attachments: []mime.Attachment{{Filename: "r.pdf", ContentType: "application/pdf", Content: []byte("%PDF-1.4")}},
	})
}

func TestApplyTrackingAddsPixelAndClickLinks(t *testing.T) {
	ctx := context.Background()
	repo := repository.NewMemoryRepository()
	w := NewDeliveryWorker(repo, storage.NewMemoryStorage(), nil, nil, nil, WorkerConfig{TrackingBaseURL: "https://mail.example.org/"})
	msg := &domain.Message{ID: "msg_t", TenantID: "ten_t", TrackOpens: true, TrackClicks: true}
	rcpt := &domain.MessageRecipient{ID: "rcpt_t"}

	out := string(w.applyTracking(ctx, msg, rcpt, trackedMessage()))

	pixel := regexp.MustCompile(`https://mail\.example\.org/o/([A-Za-z0-9_-]+)`).FindStringSubmatch(out)
	if pixel == nil {
		t.Fatalf("no open pixel in tracked message:\n%s", out)
	}
	eng := tracking.NewTrackingEngine(nil, repo)
	if ten, m, r, err := eng.VerifyOpenToken(pixel[1]); err != nil || ten != "ten_t" || m != "msg_t" || r != "rcpt_t" {
		t.Fatalf("pixel token does not verify: %v %s %s %s", err, ten, m, r)
	}
	if !strings.Contains(out, `href="https://mail.example.org/c/`) {
		t.Errorf("link not rewritten for click tracking:\n%s", out)
	}
	if !strings.Contains(out, `href="mailto:x@example.org"`) {
		t.Errorf("mailto link should be left alone")
	}
	if !strings.Contains(out, "See https://example.org/apply") {
		t.Errorf("text part should be unchanged")
	}
	if !strings.Contains(out, "Content-Disposition: attachment") {
		t.Errorf("attachment lost by tracking rewrite")
	}
}

func TestApplyTrackingOnlyWhenAskedAndPublic(t *testing.T) {
	ctx := context.Background()
	raw := trackedMessage()
	rcpt := &domain.MessageRecipient{ID: "rcpt_t"}

	public := NewDeliveryWorker(repository.NewMemoryRepository(), storage.NewMemoryStorage(), nil, nil, nil, WorkerConfig{TrackingBaseURL: "https://mail.example.org"})
	if out := public.applyTracking(ctx, &domain.Message{ID: "m", TenantID: "t"}, rcpt, raw); string(out) != string(raw) {
		t.Errorf("message without track flags was changed")
	}

	for _, base := range []string{"", "http://localhost:8080", "http://127.0.0.1:8080", "https://mailvex.local", "not a url"} {
		w := NewDeliveryWorker(repository.NewMemoryRepository(), storage.NewMemoryStorage(), nil, nil, nil, WorkerConfig{TrackingBaseURL: base})
		if out := w.applyTracking(ctx, &domain.Message{ID: "m", TenantID: "t", TrackOpens: true, TrackClicks: true}, rcpt, raw); string(out) != string(raw) {
			t.Errorf("tracking applied with non-public base %q", base)
		}
	}
}

func TestIsBroadcastStreamUsesType(t *testing.T) {
	if !isBroadcastStream(&domain.MessageStream{Name: "newsletters", Type: "broadcast"}, "newsletters", &domain.Message{}) {
		t.Errorf("custom broadcast-type stream not treated as broadcast")
	}
	if isBroadcastStream(&domain.MessageStream{Name: "receipts", Type: "transactional"}, "receipts", &domain.Message{Priority: 2}) {
		t.Errorf("transactional stream treated as broadcast")
	}
	if !isBroadcastStream(nil, "transactional", &domain.Message{Priority: 2}) {
		t.Errorf("missing stream should fall back to the queued priority")
	}
}

func TestHygieneStripsBcc(t *testing.T) {
	raw := []byte("From: a@example.org\r\nTo: b@example.com\r\nBcc: secret@example.com\r\nSubject: x\r\n\r\nbody\r\n")
	out, err := SanitizeAndDecorateMIME(raw, HygieneParams{TenantID: "t", StreamName: "transactional", SendingDomain: "example.org", RecipientID: "r", VERPToken: "v"})
	if err != nil {
		t.Fatalf("hygiene: %v", err)
	}
	if strings.Contains(strings.ToLower(string(out)), "bcc:") || strings.Contains(string(out), "secret@example.com") {
		t.Fatalf("Bcc header delivered:\n%s", out)
	}
}

func TestHygieneUsesSenderUnsubscribeURL(t *testing.T) {
	raw := []byte("From: a@example.org\r\nTo: b@example.com\r\nSubject: x\r\n\r\nbody\r\n")
	u := "https://crm.example.org/unsubscribe/abc"
	out, err := SanitizeAndDecorateMIME(raw, HygieneParams{TenantID: "t", StreamName: "broadcast", IsBroadcast: true, SendingDomain: "example.org", RecipientID: "r", VERPToken: "v", UnsubscribeURL: &u})
	if err != nil {
		t.Fatalf("hygiene: %v", err)
	}
	if !strings.Contains(string(out), "<"+u+">") {
		t.Fatalf("List-Unsubscribe does not use the sender's URL:\n%s", out)
	}
}
