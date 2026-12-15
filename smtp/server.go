package smtp

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-sasl"
	gosmtp "github.com/emersion/go-smtp"
	"github.com/senthilnasa/mailvex/core"
	"github.com/senthilnasa/mailvex/core/crypto"
	"github.com/senthilnasa/mailvex/core/dns"
	"github.com/senthilnasa/mailvex/core/domain"
	"github.com/senthilnasa/mailvex/core/inbound"
	mvxmime "github.com/senthilnasa/mailvex/core/mime"
	"github.com/senthilnasa/mailvex/core/reports"
	"github.com/senthilnasa/mailvex/core/repository"
	"github.com/senthilnasa/mailvex/core/webhooks"
)

var (
	ErrAuthFailed     = &gosmtp.SMTPError{Code: 535, EnhancedCode: gosmtp.EnhancedCode{5, 7, 8}, Message: "Authentication credentials invalid"}
	ErrRelayingDenied = &gosmtp.SMTPError{Code: 550, EnhancedCode: gosmtp.EnhancedCode{5, 7, 1}, Message: "Relaying denied: authentication required"}
	ErrSenderDenied   = &gosmtp.SMTPError{Code: 550, EnhancedCode: gosmtp.EnhancedCode{5, 7, 1}, Message: "Sender address not authorized for this credential"}
	ErrNoInboundRoute = &gosmtp.SMTPError{Code: 550, EnhancedCode: gosmtp.EnhancedCode{5, 1, 1}, Message: "Recipient address rejected: no mailbox here"}
	ErrIPBlocked      = &gosmtp.SMTPError{Code: 421, EnhancedCode: gosmtp.EnhancedCode{4, 7, 0}, Message: "Too many authentication failures, IP temporarily blocked"}
)

type Backend struct {
	repo       repository.Repository
	ingest     *core.IngestionEngine
	reports    *reports.ReportProcessor
	inbound    *inbound.InboundEngine
	mu         sync.Mutex
	authFails  map[string]int       // ip -> fail count
	blockedIPs map[string]time.Time // ip -> unblock time
}

func NewBackend(repo repository.Repository, ingest *core.IngestionEngine) *Backend {
	ib := inbound.NewInboundEngine(repo)
	if ingest != nil {
		ib.SetDelivery(ingest.Storage(), ingest, webhooks.NewDispatcher(repo, nil))
	}
	return &Backend{
		repo:       repo,
		ingest:     ingest,
		reports:    newReportProcessor(repo),
		inbound:    ib,
		authFails:  make(map[string]int),
		blockedIPs: make(map[string]time.Time),
	}
}

// newReportProcessor processes bounce, complaint and unsubscribe reports, sending their events to webhooks.
func newReportProcessor(repo repository.Repository) *reports.ReportProcessor {
	p := reports.NewReportProcessor(repo, nil, nil)
	p.SetWebhookDispatcher(webhooks.NewDispatcher(repo, nil))
	return p
}

// deliverInbound hands an incoming message to each recipient's inbound route.
func (s *Session) deliverInbound(ctx context.Context, raw []byte) error {
	subject := ""
	if parsed, err := mvxmime.Parse(raw); err == nil {
		subject = parsed.Subject
	}
	accepted := 0
	for _, rcpt := range s.to {
		_, rcptDomain, err := core.ParseCleanAddress(rcpt)
		if err != nil {
			continue
		}
		dom, err := s.backend.repo.GetDomainByName(ctx, rcptDomain)
		if err != nil || dom == nil {
			continue
		}
		if _, _, err := s.backend.inbound.ProcessInboundMessage(ctx, dom.TenantID, s.from, rcpt, subject, raw, "none", "none", "none", 0); err == nil {
			accepted++
		}
	}
	if accepted == 0 {
		return ErrNoInboundRoute
	}
	return nil
}

func (b *Backend) SetReportProcessor(p *reports.ReportProcessor) {
	b.reports = p
}

func (b *Backend) NewSession(c *gosmtp.Conn) (gosmtp.Session, error) {
	clientIP := ""
	if addr, ok := c.Conn().RemoteAddr().(*net.TCPAddr); ok {
		clientIP = addr.IP.String()
	}

	b.mu.Lock()
	if unblockTime, blocked := b.blockedIPs[clientIP]; blocked {
		if time.Now().Before(unblockTime) {
			b.mu.Unlock()
			return nil, ErrIPBlocked
		}
		delete(b.blockedIPs, clientIP)
		delete(b.authFails, clientIP)
	}
	b.mu.Unlock()

	return &Session{
		backend:  b,
		clientIP: clientIP,
	}, nil
}

type Session struct {
	backend       *Backend
	clientIP      string
	authenticated bool
	cred          *domain.SMTPCredential
	device        *domain.Device
	tenantID      string
	from          string
	to            []string
}

func (s *Session) AuthMechanisms() []string {
	return []string{sasl.Plain}
}

func (s *Session) Auth(mech string) (sasl.Server, error) {
	if mech != sasl.Plain {
		return nil, errors.New("unsupported authentication mechanism")
	}

	return sasl.NewPlainServer(func(identity, username, password string) error {
		ctx := context.Background()
		cred, err := s.backend.repo.GetSMTPCredentialByUsername(ctx, username)
		if err != nil {
			s.recordAuthFailure()
			return ErrAuthFailed
		}

		match, err := crypto.VerifyPassword(password, cred.PasswordHash)
		if err != nil || !match {
			s.recordAuthFailure()
			return ErrAuthFailed
		}

		// A credential limited to some networks only works from them.
		if !core.IPAllowed(cred.AllowedCIDRs, s.clientIP) {
			s.recordAuthFailure()
			return ErrAuthFailed
		}

		s.authenticated = true
		s.cred = cred
		s.tenantID = cred.TenantID
		return nil
	}), nil
}

func (s *Session) recordAuthFailure() {
	s.backend.mu.Lock()
	defer s.backend.mu.Unlock()

	s.backend.authFails[s.clientIP]++
	if s.backend.authFails[s.clientIP] >= 5 {
		s.backend.blockedIPs[s.clientIP] = time.Now().Add(15 * time.Minute)
	}
}

// Mail handles MAIL FROM command
func (s *Session) Mail(from string, opts *gosmtp.MailOptions) error {
	ctx := context.Background()

	// If not authenticated, check for Trusted Network IP-authenticated device (§28.1)
	if !s.authenticated {
		tenants, _ := s.backend.repo.ListOrganizations(ctx)
		// Look for a registered device matching client IP in any tenant
		for _, org := range tenants {
			tList, _ := s.backend.repo.ListTenantsByOrg(ctx, org.ID)
			for _, t := range tList {
				inTrusted, _ := s.backend.repo.IsIPInTrustedNetwork(ctx, t.ID, s.clientIP)
				if inTrusted {
					dev, err := s.backend.repo.GetDeviceByIP(ctx, t.ID, s.clientIP)
					if err == nil && dev != nil {
						s.device = dev
						s.tenantID = t.ID
						s.authenticated = true
						break
					}
				}
			}
			if s.authenticated {
				break
			}
		}
	}

	// If device is authenticated, verify allowed From addresses
	if s.device != nil && len(s.device.AllowedFrom) > 0 {
		allowed := false
		for _, a := range s.device.AllowedFrom {
			if strings.EqualFold(a, from) {
				allowed = true
				break
			}
		}
		if !allowed {
			return ErrSenderDenied
		}
	}

	// A credential limited to some sending domains may not send from others.
	if s.cred != nil && len(s.cred.AllowedDomains) > 0 {
		_, fromDomain, err := core.ParseCleanAddress(from)
		if err != nil || !core.DomainAllowed(s.cred.AllowedDomains, fromDomain) {
			return ErrSenderDenied
		}
	}

	// If still unauthenticated, relaying will be checked on RCPT TO
	s.from = from
	s.to = nil
	return nil
}

// Rcpt handles RCPT TO command and enforces open relay prevention (§4)
func (s *Session) Rcpt(to string, opts *gosmtp.RcptOptions) error {
	ctx := context.Background()

	// If session is authenticated (or verified IoT device):
	if s.authenticated {
		s.to = append(s.to, to)
		return nil
	}

	// Open Relay Prevention (§4):
	// Unauthenticated sessions may ONLY deliver to verified inbound domains hosted on Mailvex,
	// or administrative / feedback loop mailboxes (RFC 5321 §4.5.1, RFC 3464, RFC 5965)
	parts := strings.Split(to, "@")
	if len(parts) != 2 {
		return ErrRelayingDenied
	}
	localPart := strings.ToLower(parts[0])
	rcptDomain := strings.ToLower(parts[1])

	isSpecial := strings.HasPrefix(localPart, "bounce+") ||
		strings.HasPrefix(localPart, "unsubscribe+") ||
		localPart == "fbl" ||
		localPart == dns.DMARCReportMailbox ||
		localPart == "abuse" ||
		localPart == "postmaster"

	dom, err := s.backend.repo.GetDomainByName(ctx, rcptDomain)
	if !isSpecial && (err != nil || (dom.Status != "verified" && dom.Status != "degraded")) {
		// External destination without auth -> RELAYING DENIED
		return ErrRelayingDenied
	}

	// Mail for a hosted address needs an active inbound route; otherwise it is refused here, per
	// recipient, rather than accepted and dropped.
	if !isSpecial && dom != nil {
		route, err := s.backend.repo.MatchInboundRoute(ctx, dom.TenantID, strings.ToLower(strings.TrimSpace(to)))
		if err != nil || route == nil || !route.IsActive {
			s.backend.inbound.Rejected(ctx, dom.TenantID, s.from, to, "no_route")
			return ErrNoInboundRoute
		}
	}

	// Allowed inbound destination on Mailvex
	if dom != nil {
		s.tenantID = dom.TenantID
	}
	s.to = append(s.to, to)
	return nil
}

// Data handles DATA command: ingests message into Core pipeline or Report Processor
func (s *Session) Data(r io.Reader) error {
	raw, err := io.ReadAll(r)
	if err != nil {
		return err
	}

	ctx := context.Background()

	// Route special report / admin recipients (§18.1). Only for mail arriving from outside: a
	// signed-in sender writing to someone's postmaster@ or abuse@ is sending mail, not a report.
	if !s.authenticated && s.backend.reports != nil {
		for _, rcpt := range s.to {
			rcptLower := strings.ToLower(rcpt)
			parts := strings.Split(rcptLower, "@")
			if len(parts) == 2 {
				local := parts[0]
				switch {
				case strings.HasPrefix(local, "bounce+"):
					_, _ = s.backend.reports.ProcessInboundDSN(ctx, raw, rcpt)
					return nil
				case strings.HasPrefix(local, "unsubscribe+"):
					_ = s.backend.reports.ProcessMailtoUnsubscribe(ctx, rcpt, raw)
					return nil
				case local == dns.DMARCReportMailbox:
					_, _ = s.backend.reports.ProcessDMARCAggregate(ctx, raw)
					return nil
				case local == "fbl":
					_, _ = s.backend.reports.ProcessInboundARF(ctx, raw)
					return nil
				case local == "abuse" || local == "postmaster":
					_, _ = s.backend.reports.ProcessAbuseIntake(ctx, s.from, rcpt, "Abuse Notification", raw)
					return nil
				}
			}
		}
	}

	// Mail from outside for a hosted address is inbound mail: it goes to the address's route, never
	// out again as if the (unauthenticated, possibly forged) sender had sent it through Mailvex.
	if !s.authenticated {
		return s.deliverInbound(ctx, raw)
	}

	var credID *string
	streamName := ""
	if s.cred != nil {
		credID = &s.cred.ID
		// A credential bound to a stream sends on it (its suppressions, priority and headers).
		if s.cred.StreamID != nil && *s.cred.StreamID != "" {
			st, err := s.backend.repo.GetStream(ctx, s.tenantID, *s.cred.StreamID)
			if err != nil || st == nil {
				return &gosmtp.SMTPError{Code: 550, EnhancedCode: gosmtp.EnhancedCode{5, 7, 1}, Message: "The stream this credential is bound to no longer exists"}
			}
			streamName = st.Name
		}
	}

	_, err = s.backend.ingest.IngestRawMIME(ctx, s.tenantID, s.from, s.to, raw, credID, streamName)
	if err != nil {
		if errors.Is(err, core.ErrDomainNotVerified) {
			return ErrSenderDenied
		}
		return &gosmtp.SMTPError{Code: 451, EnhancedCode: gosmtp.EnhancedCode{4, 3, 0}, Message: err.Error()}
	}

	return nil
}

func (s *Session) Reset() {
	s.from = ""
	s.to = nil
}

func (s *Session) Logout() error {
	return nil
}

// Server wraps gosmtp.Server
type Server struct {
	server *gosmtp.Server
}

func NewServer(addr, hostname string, backend *Backend) *Server {
	s := gosmtp.NewServer(backend)
	s.Addr = addr
	s.Domain = hostname
	s.ReadTimeout = 30 * time.Second
	s.WriteTimeout = 30 * time.Second
	s.MaxMessageBytes = 25 * 1024 * 1024 // 25 MB default limit
	s.MaxRecipients = 50
	s.AllowInsecureAuth = true // Permitted for testing & LAN IoT submission

	return &Server{server: s}
}

func (srv *Server) ListenAndServe() error {
	return srv.server.ListenAndServe()
}

func (srv *Server) Close() error {
	return srv.server.Close()
}
