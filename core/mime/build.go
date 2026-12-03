package mime

import (
	"bytes"
	"encoding/base64"
	"fmt"
	stdmime "mime"
	"net/mail"
	"sort"
	"strings"
	"time"

	"github.com/senthilnasa/mailvex/core/crypto"
)

// Attachment is a file sent with an API message. A ContentID makes it an inline part
// (referenced from the HTML as cid:<ContentID>); without one it is a regular attachment.
type Attachment struct {
	Filename    string
	ContentType string
	Content     []byte
	ContentID   string
}

// BuildOptions describes a message assembled from API fields.
type BuildOptions struct {
	From        string
	FromName    string
	To          string
	Cc          string
	ReplyTo     string
	Subject     string
	BodyText    string
	BodyHTML    string
	Headers     map[string]string
	Attachments []Attachment
}

type entity struct {
	headers []string
	body    []byte
}

// Build constructs the MIME message. Without attachments it is text/plain, text/html or
// multipart/alternative; inline attachments wrap the body in multipart/related; regular
// attachments wrap everything in multipart/mixed.
func Build(o BuildOptions) []byte {
	var buf bytes.Buffer

	from := o.From
	if name := stripCRLF(o.FromName); name != "" {
		from = (&mail.Address{Name: name, Address: o.From}).String()
	}
	buf.WriteString(fmt.Sprintf("From: %s\r\n", from))
	buf.WriteString(fmt.Sprintf("To: %s\r\n", o.To))
	if strings.TrimSpace(o.Cc) != "" {
		buf.WriteString(fmt.Sprintf("Cc: %s\r\n", o.Cc))
	}
	if replyTo := stripCRLF(o.ReplyTo); strings.TrimSpace(replyTo) != "" {
		buf.WriteString(fmt.Sprintf("Reply-To: %s\r\n", replyTo))
	}
	buf.WriteString(fmt.Sprintf("Subject: %s\r\n", o.Subject))
	buf.WriteString(fmt.Sprintf("Date: %s\r\n", time.Now().UTC().Format(time.RFC1123Z)))
	buf.WriteString("MIME-Version: 1.0\r\n")

	keys := make([]string, 0, len(o.Headers))
	for k := range o.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		name, value := stripCRLF(k), stripCRLF(o.Headers[k])
		if name == "" {
			continue
		}
		buf.WriteString(fmt.Sprintf("%s: %s\r\n", name, value))
	}

	root := textEntity(o.BodyText, o.BodyHTML)

	var inline, regular []entity
	for _, a := range o.Attachments {
		if cid := strings.Trim(stripCRLF(a.ContentID), "<> "); cid != "" {
			inline = append(inline, attachmentEntity(a, cid))
		} else {
			regular = append(regular, attachmentEntity(a, ""))
		}
	}
	if len(inline) > 0 {
		root = multipartEntity("related", append([]entity{root}, inline...))
	}
	if len(regular) > 0 {
		root = multipartEntity("mixed", append([]entity{root}, regular...))
	}

	for _, h := range root.headers {
		buf.WriteString(h + "\r\n")
	}
	buf.WriteString("\r\n")
	buf.Write(root.body)

	return buf.Bytes()
}

func textEntity(bodyText, bodyHTML string) entity {
	hasText := strings.TrimSpace(bodyText) != ""
	hasHTML := strings.TrimSpace(bodyHTML) != ""

	plain := entity{
		headers: []string{"Content-Type: text/plain; charset=UTF-8", "Content-Transfer-Encoding: 8bit"},
		body:    []byte(bodyText + "\r\n"),
	}
	html := entity{
		headers: []string{"Content-Type: text/html; charset=UTF-8", "Content-Transfer-Encoding: 8bit"},
		body:    []byte(bodyHTML + "\r\n"),
	}

	switch {
	case hasText && hasHTML:
		return multipartEntity("alternative", []entity{plain, html})
	case hasHTML:
		return html
	default:
		return plain
	}
}

func multipartEntity(subtype string, parts []entity) entity {
	boundary := fmt.Sprintf("=_mvx_%s", crypto.NewULID(""))
	var b bytes.Buffer
	for _, p := range parts {
		b.WriteString(fmt.Sprintf("--%s\r\n", boundary))
		for _, h := range p.headers {
			b.WriteString(h + "\r\n")
		}
		b.WriteString("\r\n")
		b.Write(p.body)
		b.WriteString("\r\n")
	}
	b.WriteString(fmt.Sprintf("--%s--\r\n", boundary))

	return entity{
		headers: []string{fmt.Sprintf("Content-Type: multipart/%s; boundary=\"%s\"", subtype, boundary)},
		body:    b.Bytes(),
	}
}

func attachmentEntity(a Attachment, contentID string) entity {
	filename := stripCRLF(a.Filename)
	if i := strings.LastIndexAny(filename, `/\`); i >= 0 {
		filename = filename[i+1:]
	}
	filename = strings.TrimSpace(filename)
	if filename == "" {
		filename = "attachment"
	}

	mediaType := "application/octet-stream"
	params := map[string]string{}
	if mt, p, err := stdmime.ParseMediaType(stripCRLF(a.ContentType)); err == nil && strings.Contains(mt, "/") {
		mediaType, params = mt, p
	}
	params["name"] = filename
	contentType := stdmime.FormatMediaType(mediaType, params)
	if contentType == "" {
		contentType = stdmime.FormatMediaType("application/octet-stream", map[string]string{"name": filename})
	}

	disposition := "attachment"
	if contentID != "" {
		disposition = "inline"
	}
	headers := []string{
		"Content-Type: " + contentType,
		"Content-Transfer-Encoding: base64",
		"Content-Disposition: " + stdmime.FormatMediaType(disposition, map[string]string{"filename": filename}),
	}
	if contentID != "" {
		headers = append(headers, fmt.Sprintf("Content-ID: <%s>", contentID))
	}

	return entity{headers: headers, body: wrapBase64(a.Content)}
}

// wrapBase64 encodes data as base64 in lines of 76 characters (RFC 2045).
func wrapBase64(data []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(data)
	var b bytes.Buffer
	for len(enc) > 76 {
		b.WriteString(enc[:76])
		b.WriteString("\r\n")
		enc = enc[76:]
	}
	if enc != "" {
		b.WriteString(enc)
		b.WriteString("\r\n")
	}
	return b.Bytes()
}

func stripCRLF(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}
