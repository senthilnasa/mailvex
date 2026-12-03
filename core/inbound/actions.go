package inbound

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/senthilnasa/mailvex/core"
	"github.com/senthilnasa/mailvex/core/crypto"
	"github.com/senthilnasa/mailvex/core/domain"
	"github.com/senthilnasa/mailvex/core/mime"
	"github.com/senthilnasa/mailvex/core/storage"
	"github.com/senthilnasa/mailvex/core/webhooks"
)

// ForwardedHeader marks mail Mailvex forwarded, so a forward that comes back is not forwarded again.
const ForwardedHeader = "X-Mailvex-Forwarded"

// Raw messages up to this size are included in webhook payloads.
const maxRawInWebhook = 5 << 20

// SetDelivery gives the engine what route actions need: storage for the raw message, the ingestion
// engine for forwards, and the dispatcher for inbound.received / inbound.rejected events.
func (e *InboundEngine) SetDelivery(store storage.Storage, ingest *core.IngestionEngine, dispatcher *webhooks.Dispatcher) {
	e.store = store
	e.ingest = ingest
	e.webhooks = dispatcher
	if e.post == nil {
		e.post = postToPublicURL
	}
}

// SetPoster replaces how webhook-route payloads are posted (tests).
func (e *InboundEngine) SetPoster(post func(ctx context.Context, target string, body []byte) error) {
	e.post = post
}

// payload is what a webhook route and the inbound.received event carry.
func payload(msg *domain.InboundMessage, route *domain.InboundRoute, raw []byte) map[string]any {
	p := map[string]any{
		"id":          msg.ID,
		"inbound_id":  msg.ID,
		"route_id":    route.ID,
		"from":        msg.FromAddress,
		"to":          msg.ToAddress,
		"size_bytes":  msg.SizeBytes,
		"spf":         msg.SPFStatus,
		"dkim":        msg.DKIMStatus,
		"dmarc":       msg.DMARCStatus,
		"spam_score":  msg.SpamScore,
		"received_at": msg.CreatedAt,
	}
	if msg.Subject != nil {
		p["subject"] = *msg.Subject
	}
	if len(raw) > 0 && len(raw) <= maxRawInWebhook {
		p["raw_mime_base64"] = base64.StdEncoding.EncodeToString(raw)
	}
	return p
}

// runAction performs the route's action for a stored message.
func (e *InboundEngine) runAction(ctx context.Context, msg *domain.InboundMessage, route *domain.InboundRoute, raw []byte) error {
	target := ""
	if route.ActionTarget != nil {
		target = strings.TrimSpace(*route.ActionTarget)
	}
	switch route.Action {
	case "webhook":
		if target == "" {
			return nil // delivered through the tenant's inbound.received webhooks only
		}
		if e.post == nil {
			return errors.New("webhook delivery is not configured")
		}
		body, err := json.Marshal(map[string]any{"event": "inbound.received", "tenant_id": msg.TenantID, "data": payload(msg, route, raw)})
		if err != nil {
			return err
		}
		return e.post(ctx, target, body)
	case "forward":
		if target == "" {
			return errors.New("forward route has no destination address")
		}
		return e.forward(ctx, msg, target, raw)
	default: // store_only (discard never gets here)
		return nil
	}
}

// forward sends the message on from the address it arrived at, with the original attached. Sending
// from the original sender's address would fail their SPF/DMARC; Reply-To keeps replies going to them.
func (e *InboundEngine) forward(ctx context.Context, msg *domain.InboundMessage, target string, raw []byte) error {
	if e.ingest == nil {
		return errors.New("forwarding is not configured")
	}
	if parsed, err := mime.Parse(raw); err == nil && parsed.Headers[ForwardedHeader] != "" {
		return errors.New("not forwarding a message Mailvex already forwarded (loop)")
	}
	subject := ""
	if msg.Subject != nil {
		subject = *msg.Subject
	}
	replyTo := msg.FromAddress
	_, err := e.ingest.Ingest(ctx, &core.IngestRequest{
		TenantID:    msg.TenantID,
		Source:      "system",
		FromAddress: msg.ToAddress,
		ReplyTo:     &replyTo,
		To:          []string{target},
		Subject:     strings.TrimSpace("Fwd: " + subject),
		BodyText:    fmt.Sprintf("Forwarded by Mailvex: a message from %s to %s. The original is attached.", msg.FromAddress, msg.ToAddress),
		Headers:     map[string]string{ForwardedHeader: msg.ToAddress},
		Attachments: []mime.Attachment{{Filename: "original.eml", ContentType: "application/octet-stream", Content: raw}},
		StreamName:  "transactional",
	})
	return err
}

// dispatch sends an inbound event to the tenant's webhook endpoints.
func (e *InboundEngine) dispatch(ctx context.Context, tenantID, eventType string, data map[string]any) {
	if e.webhooks == nil {
		return
	}
	_ = e.webhooks.DispatchEvent(ctx, tenantID, crypto.NewULID(crypto.PrefixEvent), eventType, data)
}

// Rejected records that mail for an address was refused (no route, or the route is off).
func (e *InboundEngine) Rejected(ctx context.Context, tenantID, fromAddr, toAddr, reason string) {
	e.dispatch(ctx, tenantID, "inbound.rejected", map[string]any{
		"from": strings.ToLower(strings.TrimSpace(fromAddr)), "to": strings.ToLower(strings.TrimSpace(toAddr)), "reason": reason,
	})
}

// postToPublicURL posts JSON to an https URL, refusing to connect to loopback, private or
// link-local addresses (checked at connect time, so DNS cannot point it at internal services).
func postToPublicURL(ctx context.Context, target string, body []byte) error {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return errors.New("webhook route target must be an https URL")
	}
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
				return fmt.Errorf("refusing to post to non-public address %s", host)
			}
			return nil
		},
	}
	client := &http.Client{
		Timeout:   15 * time.Second,
		Transport: &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: 10 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Mailvex-Inbound/1.0")
	req.Header.Set("X-Mailvex-Event", "inbound.received")
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("webhook route target answered %d", res.StatusCode)
	}
	return nil
}
