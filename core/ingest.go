package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/senthilnasa/mailvex/core/crypto"
	"github.com/senthilnasa/mailvex/core/domain"
	"github.com/senthilnasa/mailvex/core/mime"
	"github.com/senthilnasa/mailvex/core/repository"
	"github.com/senthilnasa/mailvex/core/storage"
)

// ParseCleanAddress extracts the clean RFC 5321 addr-spec and domain, supporting "Display Name <email@domain>" and "<email@domain>"
func ParseCleanAddress(raw string) (address, dom string, err error) {
	raw = strings.TrimSpace(raw)
	if parsed, pErr := mail.ParseAddress(raw); pErr == nil && parsed.Address != "" {
		raw = parsed.Address
	} else {
		raw = strings.Trim(raw, "<>")
	}
	raw = strings.ToLower(strings.TrimSpace(raw))
	parts := strings.Split(raw, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("invalid email address: %s", raw)
	}
	cleanDomain := strings.Trim(parts[1], "> \t\r\n")
	cleanAddr := parts[0] + "@" + cleanDomain
	return cleanAddr, cleanDomain, nil
}

var (
	ErrDomainNotVerified = errors.New("domain_not_verified")
	ErrRelayingDenied    = errors.New("relaying_denied")
	ErrHeaderInjection   = errors.New("header_injection")
)

type IngestRequest struct {
	TenantID         string
	Source           string // "api", "smtp", "system"
	APIKeyID         *string
	SMTPCredentialID *string
	FromAddress      string
	FromName         string
	To               []string
	Cc               []string
	Bcc              []string
	ReplyTo          *string
	Subject          string
	BodyText         string
	BodyHTML         string
	RawMIME          []byte
	Headers          map[string]string
	Attachments      []mime.Attachment
	StreamName       string
	// TrackOpens / TrackClicks: nil means the sending domain's default (Domain.TrackOpens/Clicks),
	// which is also what SMTP-submitted mail gets.
	TrackOpens     *bool
	TrackClicks    *bool
	UnsubscribeURL   string
	ScheduledAt      *time.Time // held in the queue until then; nil or past sends now
	Tags             []string
	Metadata         map[string]string
	Environment      string // "live", "development", "test"
}

func boolOr(v *bool, def bool) bool {
	if v != nil {
		return *v
	}
	return def
}

type IngestResult struct {
	MessageID   string `json:"id"`
	Status      string `json:"status"` // "queued"
	Environment string `json:"environment"` // "live", "development"
	RecipientIDs []string `json:"recipient_ids"`
}

type IngestionEngine struct {
	repo    repository.Repository
	storage storage.Storage
}

// Storage is where the engine keeps message bodies.
func (eng *IngestionEngine) Storage() storage.Storage {
	return eng.storage
}

func NewIngestionEngine(repo repository.Repository, store storage.Storage) *IngestionEngine {
	return &IngestionEngine{
		repo:    repo,
		storage: store,
	}
}

// Ingest performs unified ingestion across API and SMTP (§13.1)
func (eng *IngestionEngine) Ingest(ctx context.Context, req *IngestRequest) (*IngestResult, error) {
	// 1. Validate inputs and guard against CRLF/header injection (§23.3)
	if strings.ContainsAny(req.FromAddress, "\r\n") || strings.ContainsAny(req.Subject, "\r\n") {
		return nil, ErrHeaderInjection
	}
	for _, addr := range append(append(append([]string{}, req.To...), req.Cc...), req.Bcc...) {
		if strings.ContainsAny(addr, "\r\n") {
			return nil, ErrHeaderInjection
		}
	}

	if len(req.To)+len(req.Cc)+len(req.Bcc) == 0 {
		return nil, errors.New("no recipients specified")
	}

	// 2. Extract from domain and verify ownership
	cleanFrom, fromDomainName, err := ParseCleanAddress(req.FromAddress)
	if err != nil {
		return nil, errors.New("invalid from address format")
	}
	req.FromAddress = cleanFrom

	fromDom, err := eng.repo.GetDomainByName(ctx, fromDomainName)
	if err != nil {
		return nil, fmt.Errorf("%w: domain %s not registered", ErrDomainNotVerified, fromDomainName)
	}

	if fromDom.TenantID != req.TenantID {
		return nil, fmt.Errorf("%w: domain %s belongs to another tenant", ErrDomainNotVerified, fromDomainName)
	}

	if fromDom.Status != "verified" && fromDom.Status != "degraded" {
		return nil, fmt.Errorf("%w: domain %s is in %s status", ErrDomainNotVerified, fromDomainName, fromDom.Status)
	}

	// 3. Resolve tenant environment
	tenant, err := eng.repo.GetTenant(ctx, req.TenantID)
	if err != nil {
		return nil, err
	}

	env := req.Environment
	if env == "" {
		env = tenant.Environment
	}
	if env == "test" {
		env = "development"
	}
	if env == "" {
		env = "live"
	}

	// 4. Resolve stream
	streamName := req.StreamName
	if streamName == "" {
		streamName = "transactional"
	}

	streams, _ := eng.repo.ListStreams(ctx, req.TenantID)
	var streamID string
	streamType := "transactional"
	if streamName == "broadcast" {
		streamType = "broadcast"
	}
	for _, s := range streams {
		if s.Name == streamName {
			streamID = s.ID
			if s.Type == "broadcast" || s.Type == "transactional" {
				streamType = s.Type
			}
			break
		}
	}
	if streamID == "" {
		streamID = crypto.NewULID(crypto.PrefixStream)
	}

	// 5. Generate message and IDs
	msgID := crypto.NewULID(crypto.PrefixMessage)
	headerMsgID := fmt.Sprintf("<%s@%s>", crypto.NewULID(""), fromDomainName)

	// The stream's type, not its name, decides: a custom stream can be a broadcast stream.
	priority := 1
	if streamType == "broadcast" {
		priority = 2
	}

	msg := &domain.Message{
		ID:               msgID,
		TenantID:         req.TenantID,
		StreamID:         streamID,
		DomainID:         fromDom.ID,
		Source:           req.Source,
		APIKeyID:         req.APIKeyID,
		SMTPCredentialID: req.SMTPCredentialID,
		FromAddress:      req.FromAddress,
		FromName:         req.FromName,
		ReplyTo:          req.ReplyTo,
		Subject:          req.Subject,
		MessageIDHeader:  headerMsgID,
		Status:           "queued",
		Priority:         priority,
		Environment:      env,
		SizeBytes:        len(req.RawMIME) + len(req.BodyText) + len(req.BodyHTML),
		Tags:             req.Tags,
		Metadata:         req.Metadata,
		TrackOpens:       boolOr(req.TrackOpens, fromDom.TrackOpens),
		TrackClicks:      boolOr(req.TrackClicks, fromDom.TrackClicks),
		QueuedAt:         time.Now().UTC(),
		CreatedAt:        time.Now().UTC(),
	}

	if u := strings.TrimSpace(req.UnsubscribeURL); u != "" {
		msg.UnsubscribeURL = &u
	}
	availableAt := time.Now().UTC()
	if req.ScheduledAt != nil && req.ScheduledAt.After(availableAt) {
		at := req.ScheduledAt.UTC()
		msg.ScheduledAt = &at
		availableAt = at
	}

	// 6. Recipients and VERP tokens (§17.2)
	var recipients []*domain.MessageRecipient
	var recipientIDs []string

	type rcptSpec struct {
		addr     string
		rcptType string
	}
	var allAddrs []rcptSpec
	for _, to := range req.To {
		allAddrs = append(allAddrs, rcptSpec{addr: to, rcptType: "to"})
	}
	for _, cc := range req.Cc {
		allAddrs = append(allAddrs, rcptSpec{addr: cc, rcptType: "cc"})
	}
	for _, bcc := range req.Bcc {
		allAddrs = append(allAddrs, rcptSpec{addr: bcc, rcptType: "bcc"})
	}

	seen := make(map[string]bool, len(allAddrs))
	for _, item := range allAddrs {
		cleanAddr, rcptDomain, err := ParseCleanAddress(item.addr)
		if err != nil || cleanAddr == "" {
			continue
		}
		// One copy per address, even when it is listed in To and Cc (or twice in one list).
		if seen[cleanAddr] {
			continue
		}
		seen[cleanAddr] = true

		rcptID := crypto.NewULID(crypto.PrefixRecipient)
		recipientIDs = append(recipientIDs, rcptID)

		// VERP token: "<rcptID>.<hmac>", so a bounce to bounce+<token>@... names its recipient
		// and cannot be forged for another one without the platform secret.
		verpToken := crypto.GenerateVERPToken(rcptID, nil)

		status := "queued"
		var suppressedReason *string
		isSuppressed, reason, _ := eng.repo.CheckSuppression(ctx, req.TenantID, streamID, cleanAddr)
		if isSuppressed {
			status = "suppressed"
			suppressedReason = &reason
		}

		rcpt := &domain.MessageRecipient{
			ID:               rcptID,
			MessageID:        msgID,
			TenantID:         req.TenantID,
			Address:          cleanAddr,
			AddressDomain:    rcptDomain,
			MXGroup:          "custom",
			Type:             item.rcptType,
			Status:           status,
			SuppressedReason: suppressedReason,
			VERPToken:        &verpToken,
			CreatedAt:        time.Now().UTC(),
		}
		recipients = append(recipients, rcpt)
	}

	// 7. Initial message events
	var events []*domain.MessageEvent
	events = append(events, &domain.MessageEvent{
		ID:         crypto.NewULID(crypto.PrefixEvent),
		TenantID:   req.TenantID,
		MessageID:  msgID,
		Type:       "message.accepted",
		Data:       `{"stream":"` + streamName + `","recipients_count":` + fmt.Sprintf("%d", len(recipients)) + `}`,
		OccurredAt: time.Now().UTC(),
		CreatedAt:  time.Now().UTC(),
	})

	for _, rcpt := range recipients {
		if rcpt.Status == "suppressed" {
			rcptIDCopy := rcpt.ID
			reasonStr := "unknown"
			if rcpt.SuppressedReason != nil {
				reasonStr = *rcpt.SuppressedReason
			}
			events = append(events, &domain.MessageEvent{
				ID:          crypto.NewULID(crypto.PrefixEvent),
				TenantID:    req.TenantID,
				MessageID:   msgID,
				RecipientID: &rcptIDCopy,
				Type:        "message.suppressed",
				Data:        `{"reason":"` + reasonStr + `","address":"` + rcpt.Address + `"}`,
				OccurredAt:  time.Now().UTC(),
				CreatedAt:   time.Now().UTC(),
			})
		}
	}

	// 8. Outbox item
	outboxStream := fmt.Sprintf("mvx:delivery:p%d", priority)
	taskPayload, _ := json.Marshal(map[string]any{
		"message_id": msgID,
		"tenant_id":  req.TenantID,
		"stream_id":  streamID,
		"priority":   priority,
	})

	outboxItem := &domain.OutboxItem{
		ID:          crypto.NewULID("out_"),
		TenantID:    req.TenantID,
		Stream:      outboxStream,
		Payload:     string(taskPayload),
		AvailableAt: availableAt,
		CreatedAt:   time.Now().UTC(),
	}

	// 9. Store body in Storage abstraction
	if len(req.RawMIME) > 0 {
		bodyKey := fmt.Sprintf("%s/%s/raw.eml", req.TenantID, msgID)
		_ = eng.storage.Put(ctx, bodyKey, req.RawMIME)
		msg.RawMIMERef = &bodyKey
	} else if req.BodyHTML != "" || req.BodyText != "" {
		replyTo := ""
		if req.ReplyTo != nil {
			replyTo = *req.ReplyTo
		}
		constructedMIME := mime.Build(mime.BuildOptions{
			From:        req.FromAddress,
			FromName:    req.FromName,
			To:          strings.Join(req.To, ", "),
			Cc:          strings.Join(req.Cc, ", "),
			ReplyTo:     replyTo,
			Subject:     req.Subject,
			BodyText:    req.BodyText,
			BodyHTML:    req.BodyHTML,
			Headers:     req.Headers,
			Attachments: req.Attachments,
		})
		msg.SizeBytes = len(constructedMIME)
		rawKey := fmt.Sprintf("%s/%s/raw.eml", req.TenantID, msgID)
		_ = eng.storage.Put(ctx, rawKey, constructedMIME)
		msg.RawMIMERef = &rawKey

		bodyKey := fmt.Sprintf("%s/%s/body.txt", req.TenantID, msgID)
		_ = eng.storage.Put(ctx, bodyKey, []byte(req.BodyText+"\n"+req.BodyHTML))
		msg.BodyRef = &bodyKey
	}

	// 10. Atomic database transaction
	if err := eng.repo.SaveMessage(ctx, msg, recipients, events, outboxItem); err != nil {
		return nil, fmt.Errorf("failed to commit message transaction: %w", err)
	}

	campaignTag := "default"
	if len(msg.Tags) > 0 {
		campaignTag = msg.Tags[0]
	}
	now := time.Now().UTC()
	for _, rcpt := range recipients {
		if rcpt.Status != "suppressed" {
			_ = eng.repo.RecordAnalyticsEvent(ctx, req.TenantID, "message.sent", &streamID, &fromDom.ID, rcpt.AddressDomain, campaignTag, 0, now)
		}
	}

	return &IngestResult{
		MessageID:    msgID,
		Status:       "queued",
		Environment:  env,
		RecipientIDs: recipientIDs,
	}, nil
}

// IngestRawMIME ingests an SMTP submission session after normalizing device MIME
// streamName is the stream the SMTP credential is bound to; empty means transactional.
func (eng *IngestionEngine) IngestRawMIME(ctx context.Context, tenantID, from string, to []string, rawMIME []byte, credID *string, streamName string) (*IngestResult, error) {
	parts := strings.Split(from, "@")
	domainName := "localhost"
	if len(parts) == 2 {
		domainName = parts[1]
	}

	normalized := mime.NormalizeDeviceMIME(rawMIME, from, domainName)
	parsed, err := mime.Parse(normalized)
	if err != nil {
		return nil, fmt.Errorf("invalid MIME message: %w", err)
	}

	if parsed.From == "" {
		parsed.From = from
	}
	var bcc []string
	if len(to) > 0 {
		// The envelope says who gets a copy; the headers say how each was addressed.
		// Envelope recipients missing from To and Cc were Bcc'd.
		parsed.To, parsed.Cc, bcc = classifyEnvelope(to, parsed.To, parsed.Cc)
	}
	var replyTo *string
	if rt := strings.TrimSpace(parsed.ReplyTo); rt != "" {
		replyTo = &rt
	}

	req := &IngestRequest{
		TenantID:         tenantID,
		Source:           "smtp",
		SMTPCredentialID: credID,
		FromAddress:      parsed.From,
		FromName:         parsed.FromName,
		ReplyTo:          replyTo,
		To:               parsed.To,
		Cc:               parsed.Cc,
		Bcc:              bcc,
		Subject:          parsed.Subject,
		BodyText:         parsed.BodyText,
		RawMIME:          normalized,
		StreamName:       streamName,
	}

	return eng.Ingest(ctx, req)
}

// classifyEnvelope sorts SMTP envelope recipients into to, cc and bcc by the message's To and Cc
// headers. Only envelope recipients are returned: header addresses not in the envelope get no copy.
func classifyEnvelope(envelope, headerTo, headerCc []string) (to, cc, bcc []string) {
	clean := func(list []string) map[string]bool {
		set := make(map[string]bool, len(list))
		for _, a := range list {
			if c, _, err := ParseCleanAddress(a); err == nil {
				set[c] = true
			}
		}
		return set
	}
	inTo, inCc := clean(headerTo), clean(headerCc)
	for _, a := range envelope {
		c, _, err := ParseCleanAddress(a)
		switch {
		case err != nil:
			to = append(to, a) // left for Ingest to skip
		case inTo[c]:
			to = append(to, a)
		case inCc[c]:
			cc = append(cc, a)
		default:
			bcc = append(bcc, a)
		}
	}
	return to, cc, bcc
}
