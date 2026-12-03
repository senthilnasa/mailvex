package worker

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	stdmime "mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/senthilnasa/mailvex/core"
	"github.com/senthilnasa/mailvex/core/domain"
	mvxmime "github.com/senthilnasa/mailvex/core/mime"
	"github.com/senthilnasa/mailvex/core/repository"
	"github.com/senthilnasa/mailvex/core/storage"
)

// An API message with an attachment keeps the file through ingestion and header hygiene.
func TestAPIAttachmentSurvivesIngestAndHygiene(t *testing.T) {
	ctx := context.Background()
	repo := repository.NewMemoryRepository()
	store := storage.NewMemoryStorage()
	engine := core.NewIngestionEngine(repo, store)

	_ = repo.CreateOrganization(ctx, &domain.Organization{ID: "org_att", Name: "Org", Slug: "org", Status: "active", CreatedAt: time.Now().UTC()})
	_ = repo.CreateTenant(ctx, &domain.Tenant{ID: "ten_att", OrganizationID: "org_att", Name: "T", Slug: "t", Environment: "live", Status: "active", CreatedAt: time.Now().UTC()})
	if err := repo.CreateDomain(ctx, &domain.Domain{ID: "dom_att", TenantID: "ten_att", Name: "example.org", Status: "verified", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("create domain: %v", err)
	}

	pdf := bytes.Repeat([]byte("%PDF-1.4 \x00\xff receipt "), 200)
	replyTo := "queries@example.org"
	res, err := engine.Ingest(ctx, &core.IngestRequest{
		TenantID:    "ten_att",
		Source:      "api",
		FromAddress: "admissions@example.org",
		FromName:    "Krea Admissions",
		ReplyTo:     &replyTo,
		To:          []string{"parent@example.com"},
		Subject:     "Receipt",
		BodyText:    "Receipt attached.",
		BodyHTML:    "<p>Receipt attached.</p>",
		Attachments: []mvxmime.Attachment{{Filename: "receipt.pdf", ContentType: "application/pdf", Content: pdf}},
	})
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}

	raw, err := store.Get(ctx, "ten_att/"+res.MessageID+"/raw.eml")
	if err != nil || len(raw) == 0 {
		t.Fatalf("raw.eml not stored: %v", err)
	}

	out, err := SanitizeAndDecorateMIME(raw, HygieneParams{TenantID: "ten_att", StreamName: "transactional", SendingDomain: "example.org", RecipientID: "rcpt_1", RecipientAddr: "parent@example.com", VERPToken: "tok"})
	if err != nil {
		t.Fatalf("hygiene: %v", err)
	}

	msg, err := mail.ReadMessage(bytes.NewReader(out))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if msg.Header.Get("Reply-To") != replyTo {
		t.Errorf("Reply-To lost: %q", msg.Header.Get("Reply-To"))
	}
	mt, params, err := stdmime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/mixed" {
		t.Fatalf("expected multipart/mixed, got %q (%v)", msg.Header.Get("Content-Type"), err)
	}

	r := multipart.NewReader(msg.Body, params["boundary"])
	found := false
	for {
		p, err := r.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("part: %v", err)
		}
		if !strings.HasPrefix(p.Header.Get("Content-Disposition"), "attachment") {
			continue
		}
		enc, _ := io.ReadAll(p)
		data, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(enc), "\r\n", ""))
		if err != nil {
			t.Fatalf("attachment base64: %v", err)
		}
		if !bytes.Equal(data, pdf) {
			t.Fatalf("attachment bytes differ: got %d, want %d", len(data), len(pdf))
		}
		found = true
	}
	if !found {
		t.Fatal("attachment missing from the delivered message")
	}
}
