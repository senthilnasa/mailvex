package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/senthilnasa/mailvex/core/crypto"
	"github.com/senthilnasa/mailvex/core/dns"
	"github.com/senthilnasa/mailvex/core/domain"
	"github.com/senthilnasa/mailvex/core/mime"
	"github.com/senthilnasa/mailvex/core/repository"
	"github.com/senthilnasa/mailvex/core/storage"
	"github.com/senthilnasa/mailvex/core/tracking"
	"github.com/senthilnasa/mailvex/core/webhooks"
)

type WorkerConfig struct {
	NodeID        string
	PlatformHost  string
	BounceDomain  string
	DefaultPort   int // default 25, can be overridden for tests
	ShutdownGrace time.Duration
	// TrackingBaseURL is the public address of the API that serves /o/ and /c/ (MVX_APP_URL).
	// Open/click tracking is skipped while it is empty or points at localhost.
	TrackingBaseURL string
	// CustomTrackingDomains points open/click links at track.<sending domain> once its CNAME
	// verified (MVX_TRACKING_CUSTOM_DOMAINS). It needs HTTPS for those names on the server, for
	// example a proxy issuing certificates on demand (see /internal/tls/ask).
	CustomTrackingDomains bool
	// SmartHost, when set, carries all outbound mail that no stored relay claims to this
	// relay instead of to recipients' MX hosts (MVX_RELAY_*). Use it when the server's IP cannot
	// send directly, for example while it has no reverse DNS.
	SmartHost *domain.Relay
	// SmartHostPassword is the relay password (MVX_RELAY_PASSWORD), kept out of the Relay record.
	SmartHostPassword string
}

type DeliveryWorker struct {
	repo              repository.Repository
	storage           storage.Storage
	router            *Router
	resolver          MXResolver
	classifier        *Classifier
	retry             *RetryScheduler
	directTransport   Transport
	relayTransport    Transport
	encryption        *crypto.EnvelopeEncryption
	webhookDispatcher *webhooks.Dispatcher
	tracking          *tracking.TrackingEngine
	cfg               WorkerConfig

	inFlightWg sync.WaitGroup
	draining   atomic.Bool
	stopCh     chan struct{}
}

func NewDeliveryWorker(
	repo repository.Repository,
	store storage.Storage,
	router *Router,
	resolver MXResolver,
	classifier *Classifier,
	cfg WorkerConfig,
) *DeliveryWorker {
	if cfg.ShutdownGrace <= 0 {
		cfg.ShutdownGrace = 30 * time.Second
	}
	if cfg.NodeID == "" {
		cfg.NodeID = "node-1"
	}
	if cfg.PlatformHost == "" {
		cfg.PlatformHost = "mailvex.local"
	}

	return &DeliveryWorker{
		repo:            repo,
		storage:         store,
		router:          router,
		resolver:        resolver,
		classifier:      classifier,
		retry:           NewRetryScheduler(),
		directTransport: NewDirectMXTransport(),
		relayTransport:  NewRelayTransport(),
		cfg:             cfg,
		tracking:        tracking.NewTrackingEngine(nil, repo),
		stopCh:          make(chan struct{}),
	}
}

// SetTransports allows injecting mock transports for testing
func (w *DeliveryWorker) SetTransports(direct, relay Transport) {
	if direct != nil {
		w.directTransport = direct
	}
	if relay != nil {
		w.relayTransport = relay
	}
}

func (w *DeliveryWorker) SetEncryption(enc *crypto.EnvelopeEncryption) {
	w.encryption = enc
}

func (w *DeliveryWorker) SetWebhookDispatcher(d *webhooks.Dispatcher) {
	w.webhookDispatcher = d
}

func (w *DeliveryWorker) recordAndDispatchEvent(ctx context.Context, tenantID string, msg *domain.Message, rcpt *domain.MessageRecipient, eventType string, eventData string, webhookData map[string]any) {
	evtID := crypto.NewULID(crypto.PrefixEvent)
	var rcptID *string
	if rcpt != nil {
		rcptID = &rcpt.ID
	}
	now := time.Now().UTC()
	_ = w.repo.AddMessageEvent(ctx, &domain.MessageEvent{
		ID:          evtID,
		TenantID:    tenantID,
		MessageID:   msg.ID,
		RecipientID: rcptID,
		Type:        eventType,
		Data:        eventData,
		OccurredAt:  now,
		CreatedAt:   now,
	})
	if w.webhookDispatcher != nil {
		_ = w.webhookDispatcher.DispatchMessageEvent(ctx, tenantID, evtID, eventType, msg.ID, msg, rcpt, webhookData)
	}
}

// isBroadcastStream tells whether a message goes out as bulk mail (List-Unsubscribe headers).
// The stream's type decides; for a stream that no longer exists, the priority it was queued with.
func isBroadcastStream(stream *domain.MessageStream, streamName string, msg *domain.Message) bool {
	if stream != nil {
		return stream.Type == "broadcast" || streamName == "broadcast"
	}
	return msg.Priority == 2
}

// applyTracking adds the open pixel and/or click redirects to the HTML of one recipient's copy,
// when the message asked for them and a public tracking address is configured.
func (w *DeliveryWorker) applyTracking(ctx context.Context, msg *domain.Message, rcpt *domain.MessageRecipient, rawMIME []byte) []byte {
	if !msg.TrackOpens && !msg.TrackClicks {
		return rawMIME
	}
	base := w.trackingBaseFor(ctx, msg)
	if base == "" {
		return rawMIME
	}
	out, err := mime.RewriteHTMLParts(rawMIME, func(html string) string {
		res, err := w.tracking.RewriteHTML(ctx, html, msg.TenantID, msg.ID, rcpt.ID, base, msg.TrackOpens, msg.TrackClicks)
		if err != nil {
			return html
		}
		return res
	})
	if err != nil {
		return rawMIME
	}
	return out
}

// trackingBaseFor is the address a message's open/click links point at: the platform's public
// tracking URL, or the same URL on track.<sending domain> when custom tracking domains are on
// and that host verified.
func (w *DeliveryWorker) trackingBaseFor(ctx context.Context, msg *domain.Message) string {
	base := publicTrackingBase(w.cfg.TrackingBaseURL)
	if base == "" || !w.cfg.CustomTrackingDomains || msg.DomainID == "" {
		return base
	}
	at := strings.LastIndex(msg.FromAddress, "@")
	if at < 0 {
		return base
	}
	sendingDomain := strings.ToLower(msg.FromAddress[at+1:])
	records, err := w.repo.GetDNSRecords(ctx, msg.DomainID)
	if err != nil || !dns.TrackingHostVerified(records, sendingDomain) {
		return base
	}
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	u.Host = "track." + sendingDomain
	return strings.TrimRight(u.String(), "/")
}

// TrackingAvailable reports whether raw is a public http(s) address that open/click tracking
// can point links at; tracking is skipped otherwise.
func TrackingAvailable(raw string) bool { return publicTrackingBase(raw) != "" }

// bounceHostFor picks the domain of the Return-Path (MAIL FROM). Bounces go to the MX of that
// domain, so it must be one whose mail reaches Mailvex:
//   - bounce.<sending domain>, once DNS verification found its MX (or legacy CNAME) pointing here
//     and, for the MX form, its SPF record: the normal case, aligned with the From domain for DMARC;
//   - MVX_BOUNCE_DOMAIN, when the operator set it to a subdomain of the sending domain;
//   - otherwise the sending domain itself (bounces then reach Mailvex only if its MX does).
func (w *DeliveryWorker) bounceHostFor(ctx context.Context, domainID, sendingDomain string) string {
	if domainID != "" {
		if records, err := w.repo.GetDNSRecords(ctx, domainID); err == nil && BounceDNSReady(records, sendingDomain) {
			return "bounce." + sendingDomain
		}
	}
	if b := w.cfg.BounceDomain; b != "" && !strings.HasSuffix(b, ".local") {
		if strings.HasSuffix(b, "."+sendingDomain) || b == sendingDomain {
			return b
		}
	}
	return sendingDomain
}

// BounceDNSReady reports whether bounce.<domain> was verified to route mail to Mailvex: an MX
// record plus its SPF TXT record, or a CNAME to bounce.<platform host> (which carries both).
func BounceDNSReady(records []*domain.DNSRecord, sendingDomain string) bool {
	name := strings.ToLower("bounce." + sendingDomain)
	mxOK, spfOK, cnameOK := false, false, false
	for _, r := range records {
		if r == nil || strings.ToLower(strings.TrimSuffix(r.Name, ".")) != name || r.Status != "pass" {
			continue
		}
		switch strings.ToUpper(r.RecordType) {
		case "MX":
			mxOK = true
		case "TXT", "SPF":
			spfOK = true
		case "CNAME":
			cnameOK = true
		}
	}
	return cnameOK || (mxOK && spfOK)
}

// publicTrackingBase returns the tracking base URL, or "" when it is not an absolute http(s) URL
// reachable from the internet (empty, localhost, loopback): rewriting links to it would break them.
func publicTrackingBase(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return ""
	}
	return strings.TrimRight(u.String(), "/")
}

// IsDraining returns true if the worker is draining for shutdown
func (w *DeliveryWorker) IsDraining() bool {
	return w.draining.Load()
}

// Drain initiates graceful shutdown, stops accepting new work, and waits for in-flight jobs (§15.3)
func (w *DeliveryWorker) Drain(gracePeriod time.Duration) bool {
	w.draining.Store(true)
	close(w.stopCh)

	if gracePeriod <= 0 {
		gracePeriod = w.cfg.ShutdownGrace
	}

	done := make(chan struct{})
	go func() {
		w.inFlightWg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return true
	case <-time.After(gracePeriod):
		return false // Timed out
	}
}

// ProcessRecipient executes the complete delivery pipeline for a single recipient (§15)
func (w *DeliveryWorker) ProcessRecipient(ctx context.Context, recipientID string) error {
	if w.draining.Load() {
		return errors.New("worker is draining")
	}

	w.inFlightWg.Add(1)
	defer w.inFlightWg.Done()

	// 1. Load recipient
	rcpt, err := w.repo.GetRecipient(ctx, recipientID)
	if err != nil {
		return fmt.Errorf("recipient not found: %w", err)
	}

	// 2. Validate state: skip if already terminal or currently deferred to future
	if rcpt.Status == "delivered" || rcpt.Status == "bounced" || rcpt.Status == "suppressed" || rcpt.Status == "failed" {
		return nil
	}
	if rcpt.NextAttemptAt != nil && time.Now().Before(*rcpt.NextAttemptAt) {
		return nil // Not yet due for retry
	}

	// 3. Load parent message
	msg, err := w.repo.GetMessageByID(ctx, rcpt.TenantID, rcpt.MessageID)
	if err != nil {
		return fmt.Errorf("message not found: %w", err)
	}
	if msg.Status == "cancelled" || (msg.ExpiresAt != nil && time.Now().After(*msg.ExpiresAt)) {
		return nil
	}

	// 4. Re-check suppression (§15 step 3: "this check ships in Phase 5, not later")
	isSuppressed, suppReason, err := w.repo.CheckSuppression(ctx, rcpt.TenantID, msg.StreamID, rcpt.Address)
	if err == nil && isSuppressed {
		_ = w.repo.UpdateRecipientDelivery(ctx, rcpt.ID, "suppressed", rcpt.Attempts, nil, nil, nil, nil, nil, &suppReason)
		_ = w.repo.AddMessageEvent(ctx, &domain.MessageEvent{
			ID:          crypto.NewULID(crypto.PrefixEvent),
			TenantID:    rcpt.TenantID,
			MessageID:   msg.ID,
			RecipientID: &rcpt.ID,
			Type:        "message.suppressed",
			Data:        eventJSON(map[string]any{"reason": suppReason, "address": rcpt.Address}),
			OccurredAt:  time.Now().UTC(),
			CreatedAt:   time.Now().UTC(),
		})
		return nil
	}

	// 5. Select route (direct MX vs relay, source IP, EHLO hostname)
	route, err := w.router.SelectRoute(ctx, rcpt.TenantID, msg.StreamID, msg.DomainID)
	if err != nil {
		return fmt.Errorf("route selection failed: %w", err)
	}
	if route.Transport != "relay" && w.cfg.SmartHost != nil {
		route = &RouteResult{Transport: "relay", Relay: w.cfg.SmartHost}
	}

	// 6. Record message.sending event
	_ = w.repo.AddMessageEvent(ctx, &domain.MessageEvent{
		ID:          crypto.NewULID(crypto.PrefixEvent),
		TenantID:    rcpt.TenantID,
		MessageID:   msg.ID,
		RecipientID: &rcpt.ID,
		Type:        "message.sending",
		Data:        eventJSON(map[string]any{"transport": route.Transport, "attempt": rcpt.Attempts + 1}),
		OccurredAt:  time.Now().UTC(),
		CreatedAt:   time.Now().UTC(),
	})

	// 7. Load raw MIME or construct from body
	var rawMIME []byte
	if msg.RawMIMERef != nil {
		rawMIME, _ = w.storage.Get(ctx, *msg.RawMIMERef)
	}
	if len(rawMIME) == 0 && msg.BodyRef != nil {
		bodyData, _ := w.storage.Get(ctx, *msg.BodyRef)
		content := string(bodyData)
		if strings.Contains(content, "<html") || strings.Contains(content, "<div") || strings.Contains(content, "<body") {
			rawMIME = mime.BuildMessage(msg.FromAddress, rcpt.Address, msg.Subject, "", content)
		} else {
			rawMIME = mime.BuildMessage(msg.FromAddress, rcpt.Address, msg.Subject, content, "")
		}
	}
	if len(rawMIME) == 0 {
		rawMIME = mime.BuildMessage(msg.FromAddress, rcpt.Address, msg.Subject, "Hello", "")
	}

	// 7b. Open/click tracking for this recipient, when the sender asked for it
	rawMIME = w.applyTracking(ctx, msg, rcpt, rawMIME)

	// 8. Resolve domain name for DKIM & headers
	domainName := "mailvex.local"
	fromParts := strings.Split(msg.FromAddress, "@")
	if len(fromParts) == 2 {
		domainName = fromParts[1]
	}

	verpToken := rcpt.ID
	if rcpt.VERPToken != nil && *rcpt.VERPToken != "" {
		verpToken = *rcpt.VERPToken
	}

	// 9. Apply Header Hygiene, VERP, List-Unsubscribe (§15 step 8, §17.2, §17.3)
	stream, _ := w.repo.GetStream(ctx, rcpt.TenantID, msg.StreamID)
	streamName := "transactional"
	if stream != nil {
		streamName = stream.Name
	}

	bounceHost := w.bounceHostFor(ctx, msg.DomainID, domainName)
	returnPath := fmt.Sprintf("bounce+%s@%s", verpToken, bounceHost)

	ehloHost := w.cfg.PlatformHost
	if route.EHLOHostname != "" {
		ehloHost = route.EHLOHostname
	}

	hygieneParams := HygieneParams{
		TenantID:      rcpt.TenantID,
		StreamName:    streamName,
		SendingDomain: domainName,
		PlatformHost:  ehloHost,
		BounceDomain:  bounceHost,
		RecipientID:   rcpt.ID,
		RecipientAddr: rcpt.Address,
		VERPToken:     verpToken,
		IsBroadcast:   isBroadcastStream(stream, streamName, msg),
		CampaignTag:   "default",
	}
	hygieneParams.PublicBaseURL = publicTrackingBase(w.cfg.TrackingBaseURL)
	if msg.UnsubscribeURL != nil && *msg.UnsubscribeURL != "" {
		hygieneParams.UnsubscribeURL = msg.UnsubscribeURL
	}
	if len(msg.Tags) > 0 {
		hygieneParams.CampaignTag = msg.Tags[0]
	}

	sanitizedMIME, err := SanitizeAndDecorateMIME(rawMIME, hygieneParams)
	if err != nil {
		return fmt.Errorf("header hygiene failed: %w", err)
	}

	// 10. DKIM Signing (§15 step 10)
	finalMIME := sanitizedMIME
	dkimKey, err := w.repo.GetActiveDKIMKey(ctx, msg.DomainID)
	if err == nil && dkimKey != nil && dkimKey.EncryptedPrivateKey != "" {
		privKeyPEM := dkimKey.EncryptedPrivateKey
		if !strings.HasPrefix(strings.TrimSpace(privKeyPEM), "-----BEGIN") && w.encryption != nil {
			if tKey, tErr := w.repo.GetActiveTenantKey(ctx, msg.TenantID); tErr == nil && tKey != nil {
				if dek, dErr := w.encryption.DecryptDEK(tKey.EncryptedDEK); dErr == nil {
					if dec, sErr := crypto.DecryptSecret(dek, privKeyPEM); sErr == nil {
						privKeyPEM = string(dec)
					}
				}
			}
		}
		signedMIME, err := crypto.SignDKIM(sanitizedMIME, domainName, dkimKey.Selector, privKeyPEM)
		if err == nil {
			finalMIME = signedMIME
		}
	}

	// 11. Prepare Delivery Request
	cleanRcptAddr := rcpt.Address
	if parsed, pErr := mail.ParseAddress(cleanRcptAddr); pErr == nil && parsed.Address != "" {
		cleanRcptAddr = parsed.Address
	} else {
		cleanRcptAddr = strings.Trim(cleanRcptAddr, "<>")
	}
	cleanRcptAddr = strings.ToLower(strings.TrimSpace(cleanRcptAddr))

	cleanRcptDomain := rcpt.AddressDomain
	if idx := strings.Index(cleanRcptAddr, "@"); idx != -1 {
		cleanRcptDomain = cleanRcptAddr[idx+1:]
	}
	cleanRcptDomain = strings.ToLower(strings.Trim(cleanRcptDomain, "> \t\r\n"))

	delReq := &DeliveryRequest{
		RecipientID:   rcpt.ID,
		RecipientAddr: cleanRcptAddr,
		ReturnPath:    returnPath,
		MIMEData:      finalMIME,
		EHLOHostname:  ehloHost,
		SourceIP:      route.SourceIP,
		TLSPolicy:     "opportunistic",
	}

	var delResp *DeliveryResponse

	if route.Transport == "relay" {
		delReq.Relay = route.Relay
		if route.Relay == w.cfg.SmartHost {
			delReq.RelayAuthPass = w.cfg.SmartHostPassword
		} else if route.Relay.AuthPassEncrypted != nil {
			delReq.RelayAuthPass = *route.Relay.AuthPassEncrypted // in production decrypted via KEK
		}
		delResp, err = w.relayTransport.Deliver(ctx, delReq)
	} else {
		// Direct MX resolution
		mxRecords, err := w.resolver.Resolve(ctx, cleanRcptDomain)
		if err != nil {
			// RFC 7505 Null MX or permanent DNS resolution failure -> hard bounce
			delResp = &DeliveryResponse{
				Success:      false,
				SMTPCode:     "550",
				EnhancedCode: "5.1.2",
				ResponseText: fmt.Sprintf("MX resolution failed: %v", err),
				RemoteMX:     cleanRcptDomain,
			}
		} else {
			// Pick highest preference MX
			primaryMX := mxRecords[0].Host
			delReq.RemoteMX = primaryMX
			delReq.RemotePort = w.cfg.DefaultPort
			delResp, err = w.directTransport.Deliver(ctx, delReq)
		}
	}

	if err != nil {
		delResp = &DeliveryResponse{
			Success:      false,
			SMTPCode:     "451",
			EnhancedCode: "4.4.0",
			ResponseText: err.Error(),
		}
	}

	// 12. Record delivery attempt in delivery_attempts table
	attemptNo := rcpt.Attempts + 1
	outcome := "delivered"
	if !delResp.Success {
		outcome = "deferred"
		if strings.HasPrefix(delResp.SMTPCode, "5") {
			outcome = "bounced"
		}
	}

	_ = w.repo.RecordDeliveryAttempt(ctx, &domain.DeliveryAttempt{
		ID:               crypto.NewULID("att_"),
		RecipientID:      rcpt.ID,
		TenantID:         rcpt.TenantID,
		AttemptNo:        attemptNo,
		IPID:             route.IPID,
		NodeID:           &w.cfg.NodeID,
		RemoteMX:         &delResp.RemoteMX,
		RemoteIP:         &delResp.RemoteIP,
		TLSVersion:       &delResp.TLSVersion,
		TLSCipher:        &delResp.TLSCipher,
		TLSPolicyApplied: &delResp.TLSPolicyApplied,
		SMTPCode:         &delResp.SMTPCode,
		EnhancedCode:     &delResp.EnhancedCode,
		SMTPResponse:     &delResp.ResponseText,
		DurationMS:       int(delResp.Duration.Milliseconds()),
		StartedAt:        time.Now().UTC().Add(-delResp.Duration),
		Outcome:          outcome,
		CreatedAt:        time.Now().UTC(),
	})

	now := time.Now().UTC()

	// 13. Process Delivery Outcome
	if delResp.Success {
		// 2xx Success: Delivered
		_ = w.repo.UpdateRecipientDelivery(ctx, rcpt.ID, "delivered", attemptNo, &delResp.SMTPCode, &delResp.ResponseText, &now, nil, nil, nil)
		w.recordAndDispatchEvent(ctx, rcpt.TenantID, msg, rcpt, "message.delivered", fmt.Sprintf(`{"smtp_code":"%s","response":"%s"}`, delResp.SMTPCode, delResp.ResponseText), map[string]any{"smtp_code": delResp.SMTPCode, "response": delResp.ResponseText})
		campaignTag := hygieneParams.CampaignTag
		_ = w.repo.RecordAnalyticsEvent(ctx, rcpt.TenantID, "message.delivered", &msg.StreamID, &msg.DomainID, rcpt.AddressDomain, campaignTag, delResp.Duration.Seconds(), now)
		_ = w.updateMessageSummary(ctx, msg.TenantID, msg.ID)
		return nil
	}

	// Delivery Failed: Classify bounce
	classification := w.classifier.Classify(delResp.SMTPCode, delResp.EnhancedCode, delResp.ResponseText)
	campaignTag := hygieneParams.CampaignTag

	if classification.Classification == "hard_bounce" || classification.Action == "suppress_immediate" {
		// 5xx Hard Bounce: suppress immediately & dead letter (§15 step 13, §16, §18)
		_ = w.repo.AddSuppression(ctx, &domain.Suppression{
			ID:            crypto.NewULID("supp_"),
			TenantID:      rcpt.TenantID,
			Address:       rcpt.Address,
			AddressDomain: rcpt.AddressDomain,
			Type:          "hard_bounce",
			Reason:        &delResp.ResponseText,
			Source:        "smtp",
			CreatedAt:     now,
		})

		_ = w.repo.UpdateRecipientDelivery(ctx, rcpt.ID, "bounced", attemptNo, &delResp.SMTPCode, &delResp.ResponseText, nil, &now, nil, nil)
		w.recordAndDispatchEvent(ctx, rcpt.TenantID, msg, rcpt, "message.bounced", fmt.Sprintf(`{"classification":"%s","reason":"%s"}`, classification.Classification, delResp.ResponseText), map[string]any{"classification": classification.Classification, "smtp_code": delResp.SMTPCode, "response": delResp.ResponseText})
		_ = w.repo.RecordAnalyticsEvent(ctx, rcpt.TenantID, "hard_bounce", &msg.StreamID, &msg.DomainID, rcpt.AddressDomain, campaignTag, 0, now)

		// Record to DLQ (§15.2)
		_ = w.repo.RecordDeadLetter(ctx, &domain.DeadLetterMessage{
			ID:               crypto.NewULID("dlq_"),
			TenantID:         rcpt.TenantID,
			MessageID:        msg.ID,
			RecipientID:      rcpt.ID,
			Destination:      rcpt.Address,
			Reason:           classification.Classification,
			LastSMTPCode:     &delResp.SMTPCode,
			LastEnhancedCode: &delResp.EnhancedCode,
			LastResponse:     &delResp.ResponseText,
			Attempts:         attemptNo,
			SourceIP:         &route.SourceIP,
			NodeID:           &w.cfg.NodeID,
			CreatedAt:        now,
		})

	} else if classification.Classification == "soft_bounce" || classification.Action == "retry" {
		// 4xx Soft Bounce / Rate Limited: schedule retry with backoff + jitter (§15.1)
		nextDelay, canRetry := w.retry.CalculateNextAttempt(attemptNo)
		if canRetry {
			nextAttempt := now.Add(nextDelay)
			_ = w.repo.UpdateRecipientDelivery(ctx, rcpt.ID, "deferred", attemptNo, &delResp.SMTPCode, &delResp.ResponseText, nil, nil, &nextAttempt, nil)
			_ = w.repo.AddMessageEvent(ctx, &domain.MessageEvent{
				ID:          crypto.NewULID(crypto.PrefixEvent),
				TenantID:    rcpt.TenantID,
				MessageID:   msg.ID,
				RecipientID: &rcpt.ID,
				Type:        "message.deferred",
				Data:        eventJSON(map[string]any{"attempt": attemptNo, "next_attempt_in_seconds": int(nextDelay.Seconds()), "reason": delResp.ResponseText}),
				OccurredAt:  now,
				CreatedAt:   now,
			})
			_ = w.repo.RecordAnalyticsEvent(ctx, rcpt.TenantID, "soft_bounce", &msg.StreamID, &msg.DomainID, rcpt.AddressDomain, campaignTag, 0, now)
		} else {
			// Retries exhausted -> failed and move to DLQ
			_ = w.repo.UpdateRecipientDelivery(ctx, rcpt.ID, "failed", attemptNo, &delResp.SMTPCode, &delResp.ResponseText, nil, nil, nil, nil)
			_ = w.repo.AddMessageEvent(ctx, &domain.MessageEvent{
				ID:          crypto.NewULID(crypto.PrefixEvent),
				TenantID:    rcpt.TenantID,
				MessageID:   msg.ID,
				RecipientID: &rcpt.ID,
				Type:        "message.failed",
				Data:        fmt.Sprintf(`{"attempts":%d,"reason":"max retries exceeded"}`, attemptNo),
				OccurredAt:  now,
				CreatedAt:   now,
			})
			_ = w.repo.RecordDeadLetter(ctx, &domain.DeadLetterMessage{
				ID:               crypto.NewULID("dlq_"),
				TenantID:         rcpt.TenantID,
				MessageID:        msg.ID,
				RecipientID:      rcpt.ID,
				Destination:      rcpt.Address,
				Reason:           "max_retries_exceeded",
				LastSMTPCode:     &delResp.SMTPCode,
				LastEnhancedCode: &delResp.EnhancedCode,
				LastResponse:     &delResp.ResponseText,
				Attempts:         attemptNo,
				SourceIP:         &route.SourceIP,
				NodeID:           &w.cfg.NodeID,
				CreatedAt:        now,
			})
		}
	} else {
		// Other fatal policy/auth rejection -> fail immediately and DLQ
		_ = w.repo.UpdateRecipientDelivery(ctx, rcpt.ID, "failed", attemptNo, &delResp.SMTPCode, &delResp.ResponseText, nil, nil, nil, nil)
		_ = w.repo.AddMessageEvent(ctx, &domain.MessageEvent{
			ID:          crypto.NewULID(crypto.PrefixEvent),
			TenantID:    rcpt.TenantID,
			MessageID:   msg.ID,
			RecipientID: &rcpt.ID,
			Type:        "message.failed",
			Data:        eventJSON(map[string]any{"reason": delResp.ResponseText}),
			OccurredAt:  now,
			CreatedAt:   now,
		})
		_ = w.repo.RecordDeadLetter(ctx, &domain.DeadLetterMessage{
			ID:               crypto.NewULID("dlq_"),
			TenantID:         rcpt.TenantID,
			MessageID:        msg.ID,
			RecipientID:      rcpt.ID,
			Destination:      rcpt.Address,
			Reason:           classification.Classification,
			LastSMTPCode:     &delResp.SMTPCode,
			LastEnhancedCode: &delResp.EnhancedCode,
			LastResponse:     &delResp.ResponseText,
			Attempts:         attemptNo,
			SourceIP:         &route.SourceIP,
			NodeID:           &w.cfg.NodeID,
			CreatedAt:        now,
		})
	}

	_ = w.updateMessageSummary(ctx, msg.TenantID, msg.ID)
	return nil
}

// updateMessageSummary recalculates message level status from recipient statuses (§13.2)
func (w *DeliveryWorker) updateMessageSummary(ctx context.Context, tenantID, messageID string) error {
	rcpts, err := w.repo.GetMessageRecipients(ctx, tenantID, messageID)
	if err != nil || len(rcpts) == 0 {
		return err
	}

	allDelivered := true
	hasDelivered := false
	allTerminal := true

	for _, r := range rcpts {
		if r.Status != "delivered" {
			allDelivered = false
		} else {
			hasDelivered = true
		}
		if r.Status == "queued" || r.Status == "deferred" || r.Status == "sending" {
			allTerminal = false
		}
	}

	newStatus := "sending"
	if allDelivered {
		newStatus = "delivered"
	} else if allTerminal && !hasDelivered {
		newStatus = "failed"
	} else if hasDelivered && !allDelivered {
		newStatus = "partially_delivered"
	}

	return w.repo.UpdateMessageStatus(ctx, tenantID, messageID, newStatus)
}

// ProcessOutboxBatch processes pending items from the outbox relay (§14.2)
func (w *DeliveryWorker) ProcessOutboxBatch(ctx context.Context, limit int) (int, error) {
	items, err := w.repo.ListPendingOutbox(ctx, limit)
	if err != nil {
		return 0, err
	}

	processed := 0
	for _, item := range items {
		var payload struct {
			MessageID string `json:"message_id"`
			TenantID  string `json:"tenant_id"`
		}
		if err := json.Unmarshal([]byte(item.Payload), &payload); err == nil {
			rcpts, err := w.repo.GetMessageRecipients(ctx, payload.TenantID, payload.MessageID)
			if err == nil {
				hasActive := false
				var earliestNextAttempt *time.Time

				for _, r := range rcpts {
					if r.Status == "queued" || r.Status == "deferred" {
						hasActive = true
						if r.NextAttemptAt != nil && time.Now().Before(*r.NextAttemptAt) {
							if earliestNextAttempt == nil || r.NextAttemptAt.Before(*earliestNextAttempt) {
								earliestNextAttempt = r.NextAttemptAt
							}
							continue
						}
						_ = w.ProcessRecipient(ctx, r.ID)
					}
				}

				// Check updated statuses
				updatedRcpts, err2 := w.repo.GetMessageRecipients(ctx, payload.TenantID, payload.MessageID)
				if err2 == nil {
					hasPending := false
					for _, r := range updatedRcpts {
						if r.Status == "queued" || r.Status == "deferred" {
							hasPending = true
							if r.NextAttemptAt != nil && (earliestNextAttempt == nil || r.NextAttemptAt.Before(*earliestNextAttempt)) {
								earliestNextAttempt = r.NextAttemptAt
							}
						}
					}
					if hasPending {
						// Keep outbox item active for next attempt
						if earliestNextAttempt != nil {
							item.AvailableAt = *earliestNextAttempt
						} else {
							item.AvailableAt = time.Now().UTC().Add(1 * time.Minute)
						}
						_ = w.repo.SaveOutboxItem(ctx, item)
						processed++
						continue
					}
				}

				if !hasActive {
					_ = w.updateMessageSummary(ctx, payload.TenantID, payload.MessageID)
				}
			}
		}
		_ = w.repo.MarkOutboxPublished(ctx, item.ID)
		processed++
	}

	return processed, nil
}

// eventJSON encodes event data. SMTP replies carry quotes and newlines, so the data must be
// marshalled rather than formatted into a JSON template.
func eventJSON(v map[string]any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}
