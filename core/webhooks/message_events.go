package webhooks

import (
	"context"

	"github.com/senthilnasa/mailvex/core/domain"
)

// DispatchMessageEvent sends a message event (message.delivered, .bounced, .complained, .opened,
// .clicked, ...) to the tenant's webhook endpoints. The data carries the message id, metadata and
// tags so the sender can match it to its own record, plus the recipient and any extra fields.
// eventID must be the id of the stored message event, so a receiver can drop repeats.
// msg may be nil: it is then loaded. A nil dispatcher does nothing.
func (d *Dispatcher) DispatchMessageEvent(ctx context.Context, tenantID, eventID, eventType, messageID string, msg *domain.Message, rcpt *domain.MessageRecipient, extra map[string]any) error {
	if d == nil {
		return nil
	}
	if msg == nil {
		loaded, _, _, err := d.repo.GetMessage(ctx, tenantID, messageID)
		if err != nil || loaded == nil {
			return err
		}
		msg = loaded
	}

	payload := map[string]any{
		"id":           msg.ID,
		"message_id":   msg.ID,
		"type":         eventType,
		"event":        eventType,
		"from_address": msg.FromAddress,
		"subject":      msg.Subject,
		"metadata":     msg.Metadata,
		"tags":         msg.Tags,
	}
	if rcpt != nil {
		payload["recipient_id"] = rcpt.ID
		payload["recipient"] = rcpt.Address
		payload["status"] = rcpt.Status
	}
	for k, v := range extra {
		payload[k] = v
	}

	return d.DispatchEvent(ctx, tenantID, eventID, eventType, payload)
}
