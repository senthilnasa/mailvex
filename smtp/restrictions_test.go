package smtp

import (
	"context"
	"strings"
	"testing"

	"github.com/senthilnasa/mailvex/core/crypto"
	"github.com/senthilnasa/mailvex/core/domain"
)

func addCredential(t *testing.T, ctx context.Context, b *Backend, tenantID, username string, mutate func(*domain.SMTPCredential)) {
	t.Helper()
	hash, _ := crypto.HashPassword("SecretPassword123")
	cred := &domain.SMTPCredential{ID: username, TenantID: tenantID, Username: username, PasswordHash: hash, RateLimit: 100}
	mutate(cred)
	if err := b.repo.CreateSMTPCredential(ctx, cred); err != nil {
		t.Fatalf("create credential: %v", err)
	}
}

func login(s *Session, username string) error {
	srv, err := s.Auth("PLAIN")
	if err != nil {
		return err
	}
	_, _, err = srv.Next([]byte("\x00" + username + "\x00SecretPassword123"))
	return err
}

func TestSMTPCredentialLimitsAreEnforced(t *testing.T) {
	repo, backend := setupTestSMTPEnvironment(t)
	ctx := context.Background()
	cred, _ := repo.GetSMTPCredentialByUsername(ctx, "smtp_user1")
	tenantID := cred.TenantID

	// Allowed networks
	addCredential(t, ctx, backend, tenantID, "office_only", func(c *domain.SMTPCredential) { c.AllowedCIDRs = []string{"10.0.0.0/8"} })
	if err := login(&Session{backend: backend, clientIP: "203.0.113.10"}, "office_only"); err == nil {
		t.Errorf("credential limited to 10.0.0.0/8 accepted a login from 203.0.113.10")
	}
	if err := login(&Session{backend: backend, clientIP: "10.1.2.3"}, "office_only"); err != nil {
		t.Errorf("login from an allowed network refused: %v", err)
	}

	// Allowed sending domains
	addCredential(t, ctx, backend, tenantID, "other_domain", func(c *domain.SMTPCredential) { c.AllowedDomains = []string{"other.test"} })
	s := &Session{backend: backend, clientIP: "203.0.113.11"}
	if err := login(s, "other_domain"); err != nil {
		t.Fatalf("login: %v", err)
	}
	if err := s.Mail("sender@acme.test", nil); err == nil {
		t.Errorf("credential limited to other.test sent from acme.test")
	}

	// Bound stream
	bulkID := crypto.NewULID(crypto.PrefixStream)
	_ = repo.CreateStream(ctx, &domain.MessageStream{ID: bulkID, TenantID: tenantID, Name: "newsletters", Type: "broadcast"})
	addCredential(t, ctx, backend, tenantID, "bulk_sender", func(c *domain.SMTPCredential) { c.StreamID = &bulkID })
	s = &Session{backend: backend, clientIP: "203.0.113.12"}
	if err := login(s, "bulk_sender"); err != nil {
		t.Fatalf("login: %v", err)
	}
	if err := s.Mail("news@acme.test", nil); err != nil {
		t.Fatalf("MAIL FROM: %v", err)
	}
	if err := s.Rcpt("reader@example.com", nil); err != nil {
		t.Fatalf("RCPT TO: %v", err)
	}
	if err := s.Data(strings.NewReader("Subject: News\r\nTo: reader@example.com\r\n\r\nhello")); err != nil {
		t.Fatalf("DATA: %v", err)
	}
	msgs, _ := repo.ListMessages(ctx, tenantID, 50)
	found := false
	for _, m := range msgs {
		if m.Subject == "News" {
			found = true
			if m.StreamID != bulkID || m.Priority != 2 {
				t.Errorf("message not sent on the credential's broadcast stream: stream=%s priority=%d", m.StreamID, m.Priority)
			}
		}
	}
	if !found {
		t.Fatalf("message not stored")
	}
}
