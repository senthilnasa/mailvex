package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	netsmtp "net/smtp"
	"strings"
	"testing"
	"time"

	gosmtp "github.com/emersion/go-smtp"
	"github.com/senthilnasa/mailvex/core/domain"
	mvxsmtp "github.com/senthilnasa/mailvex/smtp"
	"github.com/senthilnasa/mailvex/worker"
)

// envelopeSink is an SMTP server that records the MAIL FROM of what it receives.
type envelopeSink struct{ from chan string }

func (b *envelopeSink) NewSession(_ *gosmtp.Conn) (gosmtp.Session, error) {
	return &envelopeSession{b: b}, nil
}

type envelopeSession struct {
	b    *envelopeSink
	from string
}

func (s *envelopeSession) Mail(from string, _ *gosmtp.MailOptions) error { s.from = from; return nil }
func (s *envelopeSession) Rcpt(string, *gosmtp.RcptOptions) error        { return nil }
func (s *envelopeSession) Data(r io.Reader) error {
	_, _ = io.ReadAll(r)
	s.b.from <- s.from
	return nil
}
func (s *envelopeSession) Reset()        {}
func (s *envelopeSession) Logout() error { return nil }

// A message goes out with a VERP Return-Path at bounce.<domain> (its bounce DNS verified); the
// receiving system later sends a DSN to that address over SMTP; Mailvex must mark exactly that
// recipient bounced and suppress the address.
func TestAsyncBounceReachesTheRightRecipient(t *testing.T) {
	server, repo, _, tenantID, userID := setupPhase4TestEnvironment(t)
	ctx := context.Background()

	doms, _ := repo.ListDomains(ctx, tenantID)
	dom := doms[0]
	now := time.Now().UTC()
	_ = repo.SaveDNSRecords(ctx, dom.ID, []*domain.DNSRecord{
		{ID: "d1", DomainID: dom.ID, RecordType: "MX", Name: "bounce.example.com", ExpectedValue: "mx.example.com", Priority: 10, Status: "pass", CreatedAt: now},
		{ID: "d2", DomainID: dom.ID, RecordType: "TXT", Name: "bounce.example.com", ExpectedValue: "v=spf1 include:mx.example.com -all", Status: "pass", CreatedAt: now},
	})

	// Outbound: a relay that records the envelope sender.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	sink := &envelopeSink{from: make(chan string, 1)}
	out := gosmtp.NewServer(sink)
	go func() { _ = out.Serve(ln) }()
	defer out.Close()
	tid := tenantID
	_ = repo.CreateRelay(ctx, &domain.Relay{ID: "rel_b", TenantID: &tid, Name: "sink", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, TLSMode: "none", FromRewritePolicy: "preserve", IsActive: true, CreatedAt: now})

	create := httptest.NewRequest("POST", "/v1/api-keys", strings.NewReader(`{"name":"b","scopes":["send.email"]}`))
	create.Header.Set("Authorization", "Bearer "+sessionFor(t, server, userID))
	create.Header.Set("X-Tenant-ID", tenantID)
	w := httptest.NewRecorder()
	server.Handler().ServeHTTP(w, create)
	var key map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &key)
	token, _ := key["token"].(string)

	send := httptest.NewRequest("POST", "/v1/email", strings.NewReader(`{"from":"news@example.com","to":["gone@receiver.test"],"subject":"Hi","text":"Hello"}`))
	send.Header.Set("Authorization", "Bearer "+token)
	send.Header.Set("Content-Type", "application/json")
	ws := httptest.NewRecorder()
	server.Handler().ServeHTTP(ws, send)
	if ws.Code != http.StatusAccepted {
		t.Fatalf("send: %d %s", ws.Code, ws.Body.String())
	}
	var sent map[string]any
	_ = json.Unmarshal(ws.Body.Bytes(), &sent)
	msgID, _ := sent["id"].(string)

	dw := worker.NewDeliveryWorker(repo, server.Storage(), worker.NewRouter(repo, "n1"), worker.NewDNSMXResolver(time.Minute), worker.NewClassifier(nil),
		worker.WorkerConfig{NodeID: "n1", PlatformHost: "mx.example.com", DefaultPort: 25})
	if _, err := dw.ProcessOutboxBatch(ctx, 10); err != nil {
		t.Fatalf("worker: %v", err)
	}
	var returnPath string
	select {
	case returnPath = <-sink.from:
	case <-time.After(10 * time.Second):
		t.Fatal("nothing delivered")
	}
	if !strings.HasPrefix(returnPath, "bounce+rcpt_") || !strings.HasSuffix(returnPath, "@bounce.example.com") {
		t.Fatalf("Return-Path should be a signed VERP address at bounce.example.com, got %q", returnPath)
	}

	// Inbound: the remote system's DSN, over SMTP to Mailvex's MX.
	inLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	backend := mvxsmtp.NewBackend(repo, server.IngestEngine())
	in := gosmtp.NewServer(backend)
	in.Domain = "mx.example.com"
	go func() { _ = in.Serve(inLn) }()
	defer in.Close()

	dsn := fmt.Sprintf("From: MAILER-DAEMON@receiver.test\r\nTo: <%s>\r\nSubject: Undelivered Mail\r\nMIME-Version: 1.0\r\n"+
		"Content-Type: multipart/report; report-type=delivery-status; boundary=\"b1\"\r\n\r\n"+
		"--b1\r\nContent-Type: text/plain\r\n\r\nNo such user.\r\n"+
		"--b1\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; mx.receiver.test\r\n\r\n"+
		"Final-Recipient: rfc822; gone@receiver.test\r\nAction: failed\r\nStatus: 5.1.1\r\nDiagnostic-Code: smtp; 550 5.1.1 User unknown\r\n\r\n"+
		"--b1--\r\n", returnPath)
	if err := netsmtp.SendMail(inLn.Addr().String(), nil, "", []string{returnPath}, []byte(dsn)); err != nil {
		t.Fatalf("delivering the DSN: %v", err)
	}

	rcpts, _ := repo.GetMessageRecipients(ctx, tenantID, msgID)
	if len(rcpts) != 1 || rcpts[0].Status != "bounced" {
		t.Fatalf("recipient should be bounced, got %+v", rcpts[0])
	}
	if sup, _, _ := repo.CheckSuppression(ctx, tenantID, "", "gone@receiver.test"); !sup {
		t.Fatalf("bounced address should be suppressed")
	}
}
