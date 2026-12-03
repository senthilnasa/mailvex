package smtp

import (
	"context"
	"strings"
	"testing"

	"github.com/senthilnasa/mailvex/core/domain"
)

// Mail from outside, claiming to be from a hosted domain, must never be sent onward as outgoing
// mail (signed with that domain's DKIM key). It goes to the recipient's inbound route, if any.
func TestUnauthenticatedMailIsInboundNotOutbound(t *testing.T) {
	repo, backend := setupTestSMTPEnvironment(t)
	ctx := context.Background()
	cred, _ := repo.GetSMTPCredentialByUsername(ctx, "smtp_user1")
	tenantID := cred.TenantID

	// No route: refused at RCPT, per recipient.
	s := &Session{backend: backend, clientIP: "198.51.100.7"}
	if err := s.Mail("ceo@acme.test", nil); err != nil {
		t.Fatalf("MAIL FROM: %v", err)
	}
	if err := s.Rcpt("staff@acme.test", nil); err == nil {
		t.Fatal("mail for a hosted address with no inbound route was accepted")
	}

	// With a store_only route: accepted as inbound mail, and nothing is queued for sending.
	_ = repo.CreateInboundRoute(ctx, &domain.InboundRoute{ID: "r_staff", TenantID: tenantID, Priority: 1, MatchType: "exact", Pattern: "staff@acme.test", Action: "store_only", IsActive: true})
	s = &Session{backend: backend, clientIP: "198.51.100.7"}
	_ = s.Mail("ceo@acme.test", nil)
	if err := s.Rcpt("staff@acme.test", nil); err != nil {
		t.Fatalf("RCPT with a route: %v", err)
	}
	if err := s.Data(strings.NewReader("From: ceo@acme.test\r\nTo: staff@acme.test\r\nSubject: Urgent wire\r\n\r\nPay now.")); err != nil {
		t.Fatalf("DATA: %v", err)
	}

	if pending, _ := repo.ListPendingOutbox(ctx, 10); len(pending) != 0 {
		t.Fatalf("unauthenticated mail was queued for outbound delivery (%d outbox items)", len(pending))
	}
	if sent, _ := repo.ListMessages(ctx, tenantID, 10); len(sent) != 0 {
		t.Fatalf("unauthenticated mail became an outgoing message")
	}
	got, _ := repo.ListInboundMessages(ctx, tenantID, 10, 0)
	if len(got) != 1 || got[0].ToAddress != "staff@acme.test" || got[0].Status != "processed" {
		t.Fatalf("inbound message not recorded: %+v", got)
	}
}

// A signed-in sender writing to someone's postmaster@ is sending mail, not filing an abuse report.
func TestAuthenticatedMailToPostmasterIsSent(t *testing.T) {
	repo, backend := setupTestSMTPEnvironment(t)
	ctx := context.Background()
	s := &Session{backend: backend, clientIP: "203.0.113.10"}
	if err := login(s, "smtp_user1"); err != nil {
		t.Fatalf("login: %v", err)
	}
	_ = s.Mail("sender@acme.test", nil)
	_ = s.Rcpt("postmaster@example.com", nil)
	if err := s.Data(strings.NewReader("Subject: Hello\r\nTo: postmaster@example.com\r\n\r\nhi")); err != nil {
		t.Fatalf("DATA: %v", err)
	}
	if pending, _ := repo.ListPendingOutbox(ctx, 10); len(pending) != 1 {
		t.Fatalf("mail to postmaster@ was swallowed instead of sent (%d outbox items)", len(pending))
	}
}
