package api

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	gosmtp "github.com/emersion/go-smtp"
	"github.com/senthilnasa/mailvex/core/domain"
	"github.com/senthilnasa/mailvex/worker"
)

type sinkBackend struct{ got chan []byte }

func (b *sinkBackend) NewSession(_ *gosmtp.Conn) (gosmtp.Session, error) {
	return &sinkSession{b: b}, nil
}

type sinkSession struct{ b *sinkBackend }

func (s *sinkSession) Mail(string, *gosmtp.MailOptions) error { return nil }
func (s *sinkSession) Rcpt(string, *gosmtp.RcptOptions) error { return nil }
func (s *sinkSession) Data(r io.Reader) error {
	raw, err := io.ReadAll(r)
	if err == nil {
		s.b.got <- raw
	}
	return err
}
func (s *sinkSession) Reset()        {}
func (s *sinkSession) Logout() error { return nil }

// The payload the PHP SDK (mailvex-php) sends for an email with a file, through the HTTP API and the
// delivery worker, to what an SMTP server actually receives: the file must still be there.
func TestAPIAttachmentReachesTheReceivingServer(t *testing.T) {
	server, repo, _, tenantID, userID := setupPhase4TestEnvironment(t)
	ctx := context.Background()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	sink := &sinkBackend{got: make(chan []byte, 1)}
	srv := gosmtp.NewServer(sink)
	srv.AllowInsecureAuth = true
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	tid := tenantID
	_ = repo.CreateRelay(ctx, &domain.Relay{ID: "rel_sink", TenantID: &tid, Name: "sink", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, TLSMode: "none", FromRewritePolicy: "preserve", IsActive: true, CreatedAt: time.Now().UTC()})

	create := httptest.NewRequest("POST", "/v1/api-keys", strings.NewReader(`{"name":"crm","scopes":["send.email"]}`))
	create.Header.Set("Authorization", "Bearer "+sessionFor(t, server, userID))
	create.Header.Set("X-Tenant-ID", tenantID)
	w := httptest.NewRecorder()
	server.Handler().ServeHTTP(w, create)
	var key map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &key)
	token, _ := key["token"].(string)
	if token == "" {
		t.Fatalf("no key: %d %s", w.Code, w.Body.String())
	}

	// As built by EmailMessage::toArray() in mailvex-php 1.0.1.
	payload := `{
		"from": "Krea Admissions <admissions@example.com>",
		"to": ["Parent <parent@example.org>"],
		"subject": "Offer letter",
		"stream": "transactional",
		"reply_to": "help@example.com",
		"html": "<p>Please find attached.</p>",
		"text": "Please find attached.",
		"attachments": [{"filename": "Offer letter - 2027.pdf", "content_type": "application/pdf", "content": "JVBERi0xLjQKJSBmYWtlIHBkZiBieXRlcwo="}],
		"headers": {"X-Krea-Message": "01JTEST"},
		"tags": ["offer"],
		"metadata": {"krea_message": "01JTEST"},
		"track_opens": false,
		"track_clicks": false
	}`
	send := httptest.NewRequest("POST", "/v1/email", strings.NewReader(payload))
	send.Header.Set("Authorization", "Bearer "+token)
	send.Header.Set("Content-Type", "application/json")
	ws := httptest.NewRecorder()
	server.Handler().ServeHTTP(ws, send)
	if ws.Code != http.StatusAccepted {
		t.Fatalf("send refused: %d %s", ws.Code, ws.Body.String())
	}

	dw := worker.NewDeliveryWorker(repo, server.Storage(), worker.NewRouter(repo, "n1"), worker.NewDNSMXResolver(time.Minute), worker.NewClassifier(nil),
		worker.WorkerConfig{NodeID: "n1", PlatformHost: "mx.example.com", BounceDomain: "bounce.example.com", DefaultPort: 25})
	if _, err := dw.ProcessOutboxBatch(ctx, 10); err != nil {
		t.Fatalf("worker: %v", err)
	}

	select {
	case raw := <-sink.got:
		got := string(raw)
		for _, want := range []string{
			"multipart/mixed",
			`Content-Disposition: attachment; filename="Offer letter - 2027.pdf"`,
			"JVBERi0xLjQKJSBmYWtlIHBkZiBieXRlcwo=",
			"Reply-To: help@example.com",
			"X-Krea-Message: 01JTEST",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("delivered message lacks %q:\n%s", want, got)
			}
		}
	case <-time.After(10 * time.Second):
		t.Fatal("nothing reached the receiving server")
	}
}
