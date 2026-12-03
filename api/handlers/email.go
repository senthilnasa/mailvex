package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/senthilnasa/mailvex/api/middleware"
	"github.com/senthilnasa/mailvex/core"
	"github.com/senthilnasa/mailvex/core/domain"
	"github.com/senthilnasa/mailvex/core/mime"
	"github.com/senthilnasa/mailvex/core/template"
)

type SendEmailRequest struct {
	From              string                 `json:"from"`
	To                []string               `json:"to"`
	Cc                []string               `json:"cc,omitempty"`
	Bcc               []string               `json:"bcc,omitempty"`
	ReplyTo           string                 `json:"reply_to,omitempty"`
	Subject           string                 `json:"subject"`
	Text              string                 `json:"text,omitempty"`
	HTML              string                 `json:"html,omitempty"`
	Attachments       []AttachmentItem       `json:"attachments,omitempty"`
	Headers           map[string]string      `json:"headers,omitempty"`
	Tags              []string               `json:"tags,omitempty"`
	Metadata          map[string]string      `json:"metadata,omitempty"`
	TemplateID        string                 `json:"template_id,omitempty"`
	TemplateVariables map[string]interface{} `json:"template_variables,omitempty"`
	Stream            string                 `json:"stream,omitempty"`
	TrackOpens        *bool                  `json:"track_opens,omitempty"`
	TrackClicks       *bool                  `json:"track_clicks,omitempty"`
	ScheduledAt       *time.Time             `json:"scheduled_at,omitempty"`
	UnsubscribeURL    string                 `json:"unsubscribe_url,omitempty"`
}

type AttachmentItem struct {
	Filename    string  `json:"filename"`
	ContentType string  `json:"content_type"`
	Content     string  `json:"content"` // base64
	ContentID   *string `json:"content_id,omitempty"`
}

type BatchRecipientOverride struct {
	To                string                 `json:"to"`
	TemplateVariables map[string]interface{} `json:"template_variables,omitempty"`
	Metadata          map[string]string      `json:"metadata,omitempty"`
}

type SendBatchEmailRequest struct {
	SendEmailRequest
	Recipients []BatchRecipientOverride `json:"recipients"`
}

func containsCRLF(s string) bool {
	return strings.Contains(s, "\r") || strings.Contains(s, "\n")
}

func validateCustomHeaders(headers map[string]string) error {
	if len(headers) > 20 {
		return fmt.Errorf("custom headers count exceeds maximum of 20")
	}

	prohibited := map[string]bool{
		"from":                   true,
		"to":                     true,
		"cc":                     true,
		"bcc":                    true,
		"received":               true,
		"return-path":            true,
		"authentication-results": true,
		"message-id":             true,
	}

	for k, v := range headers {
		if containsCRLF(k) || containsCRLF(v) {
			return fmt.Errorf("header_injection: CRLF detected in header %s", k)
		}
		lowerK := strings.ToLower(k)
		if prohibited[lowerK] || strings.HasPrefix(lowerK, "dkim-") {
			return fmt.Errorf("header_not_allowed: header %s is reserved", k)
		}
		if !strings.HasPrefix(lowerK, "x-") && lowerK != "list-id" && lowerK != "precedence" {
			return fmt.Errorf("header_not_allowed: header %s must be X-* or List-Id or Precedence", k)
		}
	}
	return nil
}

// checkKeyRestrictions holds an API key to its allowed sending domains and stream. A key bound to
// a stream sends on it when the request names none, and may not name another one.
// On failure it writes the error response and returns false.
func (a *API) checkKeyRestrictions(w http.ResponseWriter, r *http.Request, tenantID, fromDomain string, stream *string) bool {
	k, _ := r.Context().Value(middleware.APIKeyKey).(*domain.APIKey)
	if k == nil {
		return true
	}
	if !core.DomainAllowed(k.AllowedDomains, fromDomain) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":"sender_domain_not_allowed","message":"This API key may not send from this domain"}}`))
		return false
	}
	if k.StreamID != nil && *k.StreamID != "" {
		st, err := a.repo.GetStream(r.Context(), tenantID, *k.StreamID)
		if err != nil || st == nil {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":"stream_not_allowed","message":"The stream this API key is bound to no longer exists"}}`))
			return false
		}
		if *stream == "" {
			*stream = st.Name
		} else if *stream != st.Name {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":"stream_not_allowed","message":"This API key may only send on its own stream"}}`))
			return false
		}
	}
	return true
}

// validateUnsubscribeURL accepts an empty value or an absolute http(s) URL on one line.
// On failure it writes the error response and returns false.
func validateUnsubscribeURL(w http.ResponseWriter, raw string) bool {
	if raw == "" {
		return true
	}
	u, err := url.Parse(raw)
	if containsCRLF(raw) || err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"code":"invalid_unsubscribe_url","message":"unsubscribe_url must be an absolute http(s) URL"}}`))
		return false
	}
	return true
}

// decodeAttachments decodes the base64 attachments of a send request and enforces the 20 MB total.
// On failure it writes the error response and returns false.
func decodeAttachments(w http.ResponseWriter, items []AttachmentItem) ([]mime.Attachment, bool) {
	var total int64
	out := make([]mime.Attachment, 0, len(items))
	for _, att := range items {
		decoded, err := base64.StdEncoding.DecodeString(att.Content)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"code":"invalid_attachment","message":"Attachment content must be valid base64"}}`))
			return nil, false
		}
		if containsCRLF(att.Filename) || containsCRLF(att.ContentType) || (att.ContentID != nil && containsCRLF(*att.ContentID)) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"code":"header_injection","message":"CRLF characters detected in attachment fields"}}`))
			return nil, false
		}
		total += int64(len(decoded))
		a := mime.Attachment{Filename: att.Filename, ContentType: att.ContentType, Content: decoded}
		if att.ContentID != nil {
			a.ContentID = *att.ContentID
		}
		out = append(out, a)
	}
	if total > 20*1024*1024 {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"code":"attachment_limit_exceeded","message":"Total attachments size cannot exceed 20 MB"}}`))
		return nil, false
	}
	return out, true
}

// SendEmailHandler handles POST /v1/email
func (a *API) SendEmailHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	tenantID, _ := r.Context().Value(middleware.TenantIDKey).(string)
	reqID, _ := r.Context().Value(middleware.RequestIDKey).(string)

	var apiKeyID string
	if k, ok := r.Context().Value(middleware.APIKeyKey).(*domain.APIKey); ok && k != nil {
		apiKeyID = k.ID
	}

	// 1. Read request body bytes for idempotency hashing
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, `{"error":{"code":"invalid_body","message":"Failed to read request body"}}`, http.StatusBadRequest)
		return
	}
	r.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))

	idempotencyKey := r.Header.Get("Idempotency-Key")
	if idempotencyKey == "" {
		idempotencyKey = r.Header.Get("X-Idempotency-Key")
	}
	var scopedIdemKey string
	if idempotencyKey != "" {
		scopedIdemKey = fmt.Sprintf("%s:%s", apiKeyID, idempotencyKey)
		hasher := sha256.New()
		hasher.Write(bodyBytes)
		reqHash := hex.EncodeToString(hasher.Sum(nil))

		existing, err := a.repo.GetIdempotencyRecord(r.Context(), tenantID, scopedIdemKey)
		if err == nil && existing != nil {
			if existing.Status == "in_progress" {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":{"code":"idempotency_in_progress","message":"A request with this idempotency key is currently processing"}}`))
				return
			}
			if existing.RequestHash != reqHash {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":{"code":"idempotency_key_reused","message":"Idempotency key reused with differing request payload"}}`))
				return
			}
			// Return cached original response
			w.WriteHeader(existing.StatusCode)
			_, _ = w.Write(existing.ResponseBody)
			return
		}

		// Save in-progress idempotency record
		_ = a.repo.SetIdempotencyRecord(r.Context(), &domain.IdempotencyRecord{
			ID:          fmt.Sprintf("%s:%s", tenantID, scopedIdemKey),
			TenantID:    tenantID,
			RequestHash: reqHash,
			Status:      "in_progress",
			CreatedAt:   time.Now().UTC(),
			ExpiresAt:   time.Now().UTC().Add(24 * time.Hour),
		})
	}

	// 2. Decode payload
	var req SendEmailRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		http.Error(w, `{"error":{"code":"invalid_json","message":"Malformed JSON request payload"}}`, http.StatusBadRequest)
		return
	}

	// 3. Header injection & CRLF checks
	if containsCRLF(req.From) || containsCRLF(req.ReplyTo) || containsCRLF(req.Subject) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"code":"header_injection","message":"CRLF characters detected in header or envelope field"}}`))
		return
	}
	for _, addr := range append(append(req.To, req.Cc...), req.Bcc...) {
		if containsCRLF(addr) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"code":"header_injection","message":"CRLF characters detected in recipient address"}}`))
			return
		}
	}

	// 4. Validate custom headers
	if err := validateCustomHeaders(req.Headers); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		if strings.HasPrefix(err.Error(), "header_injection") {
			_, _ = w.Write([]byte(`{"error":{"code":"header_injection","message":"CRLF characters detected in custom headers"}}`))
		} else {
			_, _ = w.Write([]byte(fmt.Sprintf(`{"error":{"code":"header_not_allowed","message":"%s"}}`, err.Error())))
		}
		return
	}

	// 5. Recipient limits
	totalRecipients := len(req.To) + len(req.Cc) + len(req.Bcc)
	if totalRecipients == 0 {
		http.Error(w, `{"error":{"code":"no_recipients","message":"At least one recipient is required"}}`, http.StatusBadRequest)
		return
	}
	if totalRecipients > 50 {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"code":"recipient_limit_exceeded","message":"Total recipients (to + cc + bcc) cannot exceed 50"}}`))
		return
	}

	// 6. Attachments check (max 20 MB total)
	attachments, ok := decodeAttachments(w, req.Attachments)
	if !ok {
		return
	}
	if !validateUnsubscribeURL(w, req.UnsubscribeURL) {
		return
	}

	// 7. Parse sender domain & verify domain ownership in tenant
	parsedFrom, err := mail.ParseAddress(req.From)
	if err != nil {
		http.Error(w, `{"error":{"code":"invalid_from","message":"Invalid sender email address"}}`, http.StatusBadRequest)
		return
	}
	fromParts := strings.Split(parsedFrom.Address, "@")
	if len(fromParts) != 2 {
		http.Error(w, `{"error":{"code":"invalid_from","message":"Invalid sender email address format"}}`, http.StatusBadRequest)
		return
	}
	fromDomain := fromParts[1]

	domainObj, err := a.repo.GetDomainByName(r.Context(), fromDomain)
	if err != nil || domainObj.TenantID != tenantID || (domainObj.Status != "verified" && domainObj.Status != "degraded") {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"code":"domain_not_verified","message":"The sending domain has not been verified."}}`))
		return
	}

	// 8. Template rendering if template_id specified
	subject := req.Subject
	htmlBody := req.HTML
	textBody := req.Text

	if req.TemplateID != "" {
		tmplVer, err := a.repo.GetPublishedTemplateVersion(r.Context(), tenantID, req.TemplateID)
		if err != nil {
			http.Error(w, `{"error":{"code":"template_not_found","message":"Published template version not found"}}`, http.StatusNotFound)
			return
		}

		s, err := template.Render(tmplVer.Subject, req.TemplateVariables, template.Options{AutoEscape: false, StrictVariables: false})
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error":{"code":"template_render_error","message":"%s"}}`, err.Error()), http.StatusBadRequest)
			return
		}
		h, err := template.Render(tmplVer.HTML, req.TemplateVariables, template.Options{AutoEscape: true, StrictVariables: false})
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error":{"code":"template_render_error","message":"%s"}}`, err.Error()), http.StatusBadRequest)
			return
		}
		t, err := template.Render(tmplVer.Text, req.TemplateVariables, template.Options{AutoEscape: false, StrictVariables: false})
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error":{"code":"template_render_error","message":"%s"}}`, err.Error()), http.StatusBadRequest)
			return
		}

		subject = s
		htmlBody = h
		textBody = t
	}

	// 9. Environment determination
	environment := "live"
	if k, ok := r.Context().Value(middleware.APIKeyKey).(*domain.APIKey); ok && k != nil && k.Environment == "test" {
		environment = "development"
	}
	if ctxEnv, ok := r.Context().Value(middleware.EnvironmentKey).(string); ok && ctxEnv == "test" {
		environment = "development"
	}

	// 10. Prepare and execute Ingestion
	stream := req.Stream
	if !a.checkKeyRestrictions(w, r, tenantID, fromDomain, &stream) {
		return
	}
	if stream == "" {
		stream = "transactional"
	}

	var apiKeyIDPtr *string
	if apiKeyID != "" {
		apiKeyIDPtr = &apiKeyID
	}

	var replyToPtr *string
	if req.ReplyTo != "" {
		replyToPtr = &req.ReplyTo
	}

	ingestReq := core.IngestRequest{
		TenantID:       tenantID,
		Source:         "api",
		APIKeyID:       apiKeyIDPtr,
		FromAddress:    parsedFrom.Address,
		FromName:       parsedFrom.Name,
		ReplyTo:        replyToPtr,
		To:             req.To,
		Cc:             req.Cc,
		Bcc:            req.Bcc,
		Subject:        subject,
		BodyHTML:       htmlBody,
		BodyText:       textBody,
		Headers:        req.Headers,
		Attachments:    attachments,
		StreamName:     stream,
		TrackOpens:     req.TrackOpens != nil && *req.TrackOpens,
		TrackClicks:    req.TrackClicks != nil && *req.TrackClicks,
		UnsubscribeURL: req.UnsubscribeURL,
		ScheduledAt:    req.ScheduledAt,
		Tags:           req.Tags,
		Metadata:       req.Metadata,
		Environment:    environment,
	}

	msgRes, err := a.ingest.Ingest(r.Context(), &ingestReq)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":{"code":"ingestion_failed","message":"%s"}}`, err.Error()), http.StatusInternalServerError)
		return
	}

	// 11. Format response
	respObj := map[string]interface{}{
		"id":          msgRes.MessageID,
		"message_id":  msgRes.MessageID,
		"status":      "queued",
		"environment": environment,
		"request_id":  reqID,
	}
	respBytes, _ := json.Marshal(respObj)

	// 12. Save completed idempotency record if key was supplied
	if scopedIdemKey != "" {
		hasher := sha256.New()
		hasher.Write(bodyBytes)
		reqHash := hex.EncodeToString(hasher.Sum(nil))

		_ = a.repo.SetIdempotencyRecord(r.Context(), &domain.IdempotencyRecord{
			ID:           fmt.Sprintf("%s:%s", tenantID, scopedIdemKey),
			TenantID:     tenantID,
			RequestHash:  reqHash,
			Status:       "completed",
			StatusCode:   http.StatusAccepted,
			ResponseBody: respBytes,
			CreatedAt:    time.Now().UTC(),
			ExpiresAt:    time.Now().UTC().Add(24 * time.Hour),
		})
	}

	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write(respBytes)
}

// SendEmailBatchHandler handles POST /v1/email/batch (up to 500 recipients)
func (a *API) SendEmailBatchHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	tenantID, _ := r.Context().Value(middleware.TenantIDKey).(string)
	reqID, _ := r.Context().Value(middleware.RequestIDKey).(string)

	var apiKeyID string
	if k, ok := r.Context().Value(middleware.APIKeyKey).(*domain.APIKey); ok && k != nil {
		apiKeyID = k.ID
	}

	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, `{"error":{"code":"invalid_body","message":"Failed to read request body"}}`, http.StatusBadRequest)
		return
	}

	idempotencyKey := r.Header.Get("Idempotency-Key")
	if idempotencyKey == "" {
		idempotencyKey = r.Header.Get("X-Idempotency-Key")
	}
	var scopedIdemKey string
	if idempotencyKey != "" {
		scopedIdemKey = fmt.Sprintf("%s:%s", apiKeyID, idempotencyKey)
		hasher := sha256.New()
		hasher.Write(bodyBytes)
		reqHash := hex.EncodeToString(hasher.Sum(nil))

		existing, err := a.repo.GetIdempotencyRecord(r.Context(), tenantID, scopedIdemKey)
		if err == nil && existing != nil {
			if existing.Status == "in_progress" {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":{"code":"idempotency_in_progress","message":"Batch request currently processing"}}`))
				return
			}
			if existing.RequestHash != reqHash {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":{"code":"idempotency_key_reused","message":"Idempotency key reused with differing batch payload"}}`))
				return
			}
			w.WriteHeader(existing.StatusCode)
			_, _ = w.Write(existing.ResponseBody)
			return
		}

		_ = a.repo.SetIdempotencyRecord(r.Context(), &domain.IdempotencyRecord{
			ID:          fmt.Sprintf("%s:%s", tenantID, scopedIdemKey),
			TenantID:    tenantID,
			RequestHash: reqHash,
			Status:      "in_progress",
			CreatedAt:   time.Now().UTC(),
			ExpiresAt:   time.Now().UTC().Add(24 * time.Hour),
		})
	}

	var req SendBatchEmailRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		http.Error(w, `{"error":{"code":"invalid_json","message":"Malformed JSON request"}}`, http.StatusBadRequest)
		return
	}

	if len(req.Recipients) == 0 {
		http.Error(w, `{"error":{"code":"no_recipients","message":"At least one recipient is required"}}`, http.StatusBadRequest)
		return
	}
	// Each batch item is its own message to one recipient; a shared Cc/Bcc would get every copy.
	if len(req.Cc) > 0 || len(req.Bcc) > 0 || len(req.To) > 0 {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"code":"unsupported_field","message":"to, cc and bcc are not supported on batch sends; list each address in recipients"}}`))
		return
	}
	if len(req.Recipients) > 500 {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"code":"batch_limit_exceeded","message":"Batch items cannot exceed 500"}}`))
		return
	}

	if err := validateCustomHeaders(req.Headers); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"code":"header_not_allowed","message":` + strconv.Quote(err.Error()) + `}}`))
		return
	}
	attachments, ok := decodeAttachments(w, req.Attachments)
	if !ok {
		return
	}
	if !validateUnsubscribeURL(w, req.UnsubscribeURL) {
		return
	}

	// Validate sender domain
	parsedFrom, err := mail.ParseAddress(req.From)
	if err != nil {
		http.Error(w, `{"error":{"code":"invalid_from","message":"Invalid sender email address"}}`, http.StatusBadRequest)
		return
	}
	fromParts := strings.Split(parsedFrom.Address, "@")
	if len(fromParts) != 2 {
		http.Error(w, `{"error":{"code":"invalid_from","message":"Invalid sender email address format"}}`, http.StatusBadRequest)
		return
	}
	fromDomain := fromParts[1]

	domainObj, err := a.repo.GetDomainByName(r.Context(), fromDomain)
	if err != nil || domainObj.TenantID != tenantID || (domainObj.Status != "verified" && domainObj.Status != "degraded") {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"code":"domain_not_verified","message":"The sending domain has not been verified."}}`))
		return
	}

	environment := "live"
	if k, ok := r.Context().Value(middleware.APIKeyKey).(*domain.APIKey); ok && k != nil && k.Environment == "test" {
		environment = "development"
	}
	if ctxEnv, ok := r.Context().Value(middleware.EnvironmentKey).(string); ok && ctxEnv == "test" {
		environment = "development"
	}

	var apiKeyIDPtr *string
	if apiKeyID != "" {
		apiKeyIDPtr = &apiKeyID
	}

	stream := req.Stream
	if !a.checkKeyRestrictions(w, r, tenantID, fromDomain, &stream) {
		return
	}
	if stream == "" {
		stream = "transactional"
	}

	type BatchItemResult struct {
		ID     string `json:"id,omitempty"`
		Status string `json:"status,omitempty"`
		Error  string `json:"error,omitempty"`
	}

	results := make([]BatchItemResult, len(req.Recipients))

	for i, rcpt := range req.Recipients {
		if containsCRLF(rcpt.To) {
			results[i] = BatchItemResult{Error: "header_injection: recipient address contains CRLF"}
			continue
		}

		// Merge metadata
		mergedMeta := make(map[string]string)
		for k, v := range req.Metadata {
			mergedMeta[k] = v
		}
		for k, v := range rcpt.Metadata {
			mergedMeta[k] = v
		}

		// Merge template variables
		mergedVars := make(map[string]interface{})
		for k, v := range req.TemplateVariables {
			mergedVars[k] = v
		}
		for k, v := range rcpt.TemplateVariables {
			mergedVars[k] = v
		}

		subject := req.Subject
		htmlBody := req.HTML
		textBody := req.Text

		if req.TemplateID != "" {
			tmplVer, err := a.repo.GetPublishedTemplateVersion(r.Context(), tenantID, req.TemplateID)
			if err != nil || tmplVer == nil {
				results[i] = BatchItemResult{Error: "template_not_found: published template version not found"}
				continue
			}
			var sErr, hErr, tErr error
			subject, sErr = template.Render(tmplVer.Subject, mergedVars, template.Options{AutoEscape: false})
			htmlBody, hErr = template.Render(tmplVer.HTML, mergedVars, template.Options{AutoEscape: true})
			textBody, tErr = template.Render(tmplVer.Text, mergedVars, template.Options{AutoEscape: false})
			if err := errors.Join(sErr, hErr, tErr); err != nil {
				results[i] = BatchItemResult{Error: "template_render_error: " + err.Error()}
				continue
			}
		}

		var replyToPtr *string
		if req.ReplyTo != "" {
			replyToPtr = &req.ReplyTo
		}

		ingestReq := core.IngestRequest{
			TenantID:       tenantID,
			Source:         "api",
			APIKeyID:       apiKeyIDPtr,
			FromAddress:    parsedFrom.Address,
			FromName:       parsedFrom.Name,
			ReplyTo:        replyToPtr,
			To:             []string{rcpt.To},
			Subject:        subject,
			BodyHTML:       htmlBody,
			BodyText:       textBody,
			Headers:        req.Headers,
			Attachments:    attachments,
			StreamName:     stream,
			TrackOpens:     req.TrackOpens != nil && *req.TrackOpens,
			TrackClicks:    req.TrackClicks != nil && *req.TrackClicks,
			UnsubscribeURL: req.UnsubscribeURL,
			ScheduledAt:    req.ScheduledAt,
			Tags:           req.Tags,
			Metadata:       mergedMeta,
			Environment:    environment,
		}

		msgRes, err := a.ingest.Ingest(r.Context(), &ingestReq)
		if err != nil {
			results[i] = BatchItemResult{Error: err.Error()}
		} else {
			results[i] = BatchItemResult{ID: msgRes.MessageID, Status: "queued"}
		}
	}

	respObj := map[string]interface{}{
		"data":        results,
		"total":       len(results),
		"request_id":  reqID,
		"environment": environment,
	}
	respBytes, _ := json.Marshal(respObj)

	if scopedIdemKey != "" {
		hasher := sha256.New()
		hasher.Write(bodyBytes)
		reqHash := hex.EncodeToString(hasher.Sum(nil))

		_ = a.repo.SetIdempotencyRecord(r.Context(), &domain.IdempotencyRecord{
			ID:           fmt.Sprintf("%s:%s", tenantID, scopedIdemKey),
			TenantID:     tenantID,
			RequestHash:  reqHash,
			Status:       "completed",
			StatusCode:   http.StatusOK,
			ResponseBody: respBytes,
			CreatedAt:    time.Now().UTC(),
			ExpiresAt:    time.Now().UTC().Add(24 * time.Hour),
		})
	}

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
}
