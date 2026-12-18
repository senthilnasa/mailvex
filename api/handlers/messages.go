package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/senthilnasa/mailvex/api/middleware"
	"github.com/senthilnasa/mailvex/core/auth"
	"github.com/senthilnasa/mailvex/core/crypto"
	"github.com/senthilnasa/mailvex/core/domain"
	mvxmime "github.com/senthilnasa/mailvex/core/mime"
	"github.com/senthilnasa/mailvex/core/repository"
)

// ListMessagesHandler lists messages with cursor-based pagination and filters
func (a *API) ListMessagesHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	tenantID, _ := r.Context().Value(middleware.TenantIDKey).(string)

	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	cursor := q.Get("cursor")
	status := q.Get("status")
	recipient := q.Get("recipient")
	from := q.Get("from")
	stream := q.Get("stream")
	tag := q.Get("tag")

	var sincePtr *time.Time
	if sinceStr := q.Get("since"); sinceStr != "" {
		if t, err := time.Parse(time.RFC3339, sinceStr); err == nil {
			sincePtr = &t
		}
	}

	var untilPtr *time.Time
	if untilStr := q.Get("until"); untilStr != "" {
		if t, err := time.Parse(time.RFC3339, untilStr); err == nil {
			untilPtr = &t
		}
	}

	filter := domain.MessageFilter{
		Limit:     limit,
		Cursor:    cursor,
		Status:    status,
		Recipient: recipient,
		From:      from,
		Stream:    stream,
		Tag:       tag,
		Since:     sincePtr,
		Until:     untilPtr,
	}

	msgs, nextCursor, hasMore, err := a.repo.ListMessagesPaginated(r.Context(), tenantID, filter)
	if err != nil {
		http.Error(w, `{"error":{"code":"internal_error","message":"`+err.Error()+`"}}`, http.StatusInternalServerError)
		return
	}

	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"data":        msgs,
		"next_cursor": nextCursor,
		"has_more":    hasMore,
	})
}

// GetMessageHandler retrieves a single message by ID
func (a *API) GetMessageHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	tenantID, _ := r.Context().Value(middleware.TenantIDKey).(string)
	id := r.PathValue("id")

	msg, err := a.repo.GetMessageByID(r.Context(), tenantID, id)
	if err != nil {
		http.Error(w, `{"error":{"code":"message_not_found","message":"Message not found"}}`, http.StatusNotFound)
		return
	}

	rcpts, _ := a.repo.GetMessageRecipients(r.Context(), tenantID, id)

	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"message":    msg,
		"recipients": rcpts,
	})
}

// GetMessageRecipientsHandler retrieves recipients for a message
func (a *API) GetMessageRecipientsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	tenantID, _ := r.Context().Value(middleware.TenantIDKey).(string)
	id := r.PathValue("id")

	rcpts, err := a.repo.GetMessageRecipients(r.Context(), tenantID, id)
	if err != nil {
		http.Error(w, `{"error":{"code":"internal_error","message":"`+err.Error()+`"}}`, http.StatusInternalServerError)
		return
	}

	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"data": rcpts,
	})
}

// GetMessageEventsHandler retrieves chronological event log for a message
func (a *API) GetMessageEventsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	tenantID, _ := r.Context().Value(middleware.TenantIDKey).(string)
	id := r.PathValue("id")

	evts, err := a.repo.GetMessageEvents(r.Context(), tenantID, id)
	if err != nil {
		http.Error(w, `{"error":{"code":"internal_error","message":"`+err.Error()+`"}}`, http.StatusInternalServerError)
		return
	}

	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"data": evts,
	})
}

// GetMessageBodyHandler returns a message's content for the inspector: "body" is the stored
// source (the MIME message, or for old API sends the text and HTML stored together), and "html",
// "text", "headers" and "attachments" are that source decoded for display. A support session
// sees none of the content.
func (a *API) GetMessageBodyHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	tenantID, _ := r.Context().Value(middleware.TenantIDKey).(string)
	id := r.PathValue("id")

	msg, err := a.repo.GetMessageByID(r.Context(), tenantID, id)
	if err != nil {
		http.Error(w, `{"error":{"code":"message_not_found","message":"Message not found"}}`, http.StatusNotFound)
		return
	}

	resp := map[string]interface{}{
		"id":          msg.ID,
		"body":        "",
		"masked":      false,
		"source":      "none",
		"size":        0,
		"html":        "",
		"text":        "",
		"headers":     []mvxmime.Header{},
		"attachments": []mvxmime.AttachmentInfo{},
	}

	// The MIME message is the full content (SMTP mail has nothing else); the body blob is kept
	// longer by retention, so it is the fallback.
	var raw []byte
	source := ""
	if msg.RawMIMERef != nil {
		if b, err := a.storage.Get(r.Context(), *msg.RawMIMERef); err == nil && len(b) > 0 {
			raw, source = b, "mime"
		}
	}
	if raw == nil && msg.BodyRef != nil {
		if b, err := a.storage.Get(r.Context(), *msg.BodyRef); err == nil {
			raw, source = b, "body"
		}
	}
	if raw == nil {
		if msg.RawMIMERef != nil || msg.BodyRef != nil {
			http.Error(w, `{"error":{"code":"body_not_found","message":"Message body not found or retention expired"}}`, http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(resp)
		return
	}

	isSupport, _ := r.Context().Value(middleware.IsSupportRoleKey).(bool)
	resp["masked"], resp["source"], resp["size"] = isSupport, source, len(raw)
	if isSupport {
		notice := auth.MaskMessageBody(string(raw), true)
		resp["body"], resp["text"] = notice, notice
		_ = json.NewEncoder(w).Encode(resp)
		return
	}
	resp["body"] = string(raw)

	if source == "mime" {
		if content, err := mvxmime.Extract(raw); err == nil {
			resp["html"], resp["text"] = content.HTML, content.Text
			resp["headers"], resp["attachments"] = content.Headers, content.Attachments
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
	}
	// The older body blob: the text, a newline, then the HTML.
	text, html := string(raw), ""
	if i := strings.Index(text, "\n<"); i >= 0 && looksLikeHTML(text[i+1:]) {
		text, html = text[:i], text[i+1:]
	} else if looksLikeHTML(text) {
		text, html = "", text
	}
	resp["text"], resp["html"] = text, html
	_ = json.NewEncoder(w).Encode(resp)
}

func looksLikeHTML(s string) bool {
	l := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(l, "<") && (strings.Contains(l, "</") || strings.Contains(l, "<br") || strings.Contains(l, "<img"))
}

// RetryMessageHandler sends a message's undelivered recipients again now: deferred, queued and
// failed recipients become due immediately instead of waiting for their scheduled retry.
func (a *API) RetryMessageHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	tenantID, _ := r.Context().Value(middleware.TenantIDKey).(string)
	id := r.PathValue("id")

	n, err := a.repo.RequeueMessage(r.Context(), tenantID, id)
	switch {
	case errors.Is(err, repository.ErrNotFound), errors.Is(err, repository.ErrCrossTenant):
		http.Error(w, `{"error":{"code":"not_found","message":"Message not found"}}`, http.StatusNotFound)
		return
	case errors.Is(err, repository.ErrMessageExpired):
		http.Error(w, `{"error":{"code":"message_expired","message":"This message has expired and can no longer be sent"}}`, http.StatusConflict)
		return
	case err != nil:
		http.Error(w, `{"error":{"code":"update_failed","message":"Failed to retry message"}}`, http.StatusInternalServerError)
		return
	case n == 0:
		http.Error(w, `{"error":{"code":"nothing_to_retry","message":"Every recipient has already been delivered, bounced or suppressed"}}`, http.StatusConflict)
		return
	}

	now := time.Now().UTC()
	data, _ := json.Marshal(map[string]any{"recipients": n})
	_ = a.repo.AddMessageEvent(r.Context(), &domain.MessageEvent{
		ID:         crypto.NewULID(crypto.PrefixEvent),
		TenantID:   tenantID,
		MessageID:  id,
		Type:       "message.retry_requested",
		Data:       string(data),
		OccurredAt: now,
		CreatedAt:  now,
	})

	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"id":       id,
		"status":   "queued",
		"requeued": n,
	})
}

// CancelMessageHandler cancels a pending or queued message
func (a *API) CancelMessageHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	tenantID, _ := r.Context().Value(middleware.TenantIDKey).(string)
	id := r.PathValue("id")

	if err := a.repo.UpdateMessageStatus(r.Context(), tenantID, id, "cancelled"); err != nil {
		http.Error(w, `{"error":{"code":"cancel_failed","message":"Failed to cancel message"}}`, http.StatusInternalServerError)
		return
	}

	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"id":     id,
		"status": "cancelled",
	})
}

// ListDevMessagesHandler lists messages intercepted in the development mailbox
func (a *API) ListDevMessagesHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	tenantID, _ := r.Context().Value(middleware.TenantIDKey).(string)

	msgs, err := a.repo.ListDevelopmentMessages(r.Context(), tenantID)
	if err != nil {
		http.Error(w, `{"error":{"code":"internal_error","message":"`+err.Error()+`"}}`, http.StatusInternalServerError)
		return
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"data": msgs,
	})
}
