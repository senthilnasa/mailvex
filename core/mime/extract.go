package mime

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	stdmime "mime"
	"mime/multipart"
	"net/mail"
	"net/textproto"
	"sort"
	"strings"
	"unicode/utf8"
)

// Content is a stored message made readable: its HTML and text bodies decoded, the headers a
// person looks at, and the attachments it carries.
type Content struct {
	HTML        string            `json:"html"`
	Text        string            `json:"text"`
	Headers     []Header          `json:"headers"`
	Attachments []AttachmentInfo  `json:"attachments"`
	inline      map[string]inline // Content-ID -> inline part, for cid: images in the HTML
}

// Header is one header field, decoded (RFC 2047 encoded words become text).
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// AttachmentInfo describes an attachment without its content.
type AttachmentInfo struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Size        int    `json:"size"`
	Inline      bool   `json:"inline"`
}

type inline struct {
	contentType string
	data        []byte
}

// maxInlineImage caps the cid: images Extract embeds into the HTML preview as data: URLs.
const maxInlineImage = 2 << 20

var wordDecoder = &stdmime.WordDecoder{CharsetReader: charsetReader}

// Extract decodes a raw MIME message for display. Multipart trees are walked; the first
// text/html and text/plain parts that are not attachments become the bodies, and inline images
// referenced as cid: in the HTML are embedded so a preview shows them.
func Extract(raw []byte) (*Content, error) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("reading message: %w", err)
	}
	c := &Content{Headers: []Header{}, Attachments: []AttachmentInfo{}, inline: map[string]inline{}}
	for _, name := range []string{"From", "Sender", "Reply-To", "To", "Cc", "Subject", "Date", "Message-ID",
		"Return-Path", "List-Unsubscribe", "List-Unsubscribe-Post", "Feedback-ID", "DKIM-Signature", "MIME-Version", "Content-Type"} {
		for _, v := range msg.Header[textproto.CanonicalMIMEHeaderKey(name)] {
			c.Headers = append(c.Headers, Header{Name: name, Value: decodeHeader(v)})
		}
	}
	var xNames []string
	for name := range msg.Header {
		if strings.HasPrefix(name, "X-") {
			xNames = append(xNames, name)
		}
	}
	sort.Strings(xNames)
	for _, name := range xNames {
		for _, v := range msg.Header[name] {
			c.Headers = append(c.Headers, Header{Name: name, Value: decodeHeader(v)})
		}
	}
	c.walk(textproto.MIMEHeader(msg.Header), msg.Body, 0)
	if c.HTML != "" && len(c.inline) > 0 {
		c.HTML = c.embedInline(c.HTML)
	}
	return c, nil
}

func decodeHeader(v string) string {
	if out, err := wordDecoder.DecodeHeader(v); err == nil {
		return out
	}
	return v
}

func (c *Content) walk(h textproto.MIMEHeader, body io.Reader, depth int) {
	if depth > 20 {
		return
	}
	ctype, params, err := stdmime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		ctype, params = "text/plain", map[string]string{}
	}
	if strings.HasPrefix(ctype, "multipart/") {
		if params["boundary"] == "" {
			return
		}
		mr := multipart.NewReader(body, params["boundary"])
		for {
			p, err := mr.NextRawPart()
			if err != nil {
				return
			}
			c.walk(p.Header, p, depth+1)
		}
	}

	raw, _ := io.ReadAll(io.LimitReader(body, 64<<20))
	data, err := decodeBody(raw, strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding"))))
	if err != nil {
		data = raw
	}

	disp, dparams, _ := stdmime.ParseMediaType(h.Get("Content-Disposition"))
	filename := dparams["filename"]
	if filename == "" {
		filename = params["name"]
	}
	filename = decodeHeader(filename)
	isAttachment := disp == "attachment" || (filename != "" && !strings.HasPrefix(ctype, "text/"))

	switch {
	case ctype == "text/html" && !isAttachment && c.HTML == "":
		c.HTML = toUTF8(data, params["charset"])
		return
	case ctype == "text/plain" && !isAttachment && c.Text == "":
		c.Text = toUTF8(data, params["charset"])
		return
	case ctype == "message/rfc822" && !isAttachment:
		// A forwarded or bounced message: list it rather than dig into it.
		filename = "message.eml"
	}

	if cid := strings.Trim(h.Get("Content-Id"), "<> "); cid != "" && strings.HasPrefix(ctype, "image/") && len(data) <= maxInlineImage {
		c.inline[cid] = inline{contentType: ctype, data: data}
	}
	if isAttachment || filename != "" || !strings.HasPrefix(ctype, "text/") {
		c.Attachments = append(c.Attachments, AttachmentInfo{
			Filename:    filename,
			ContentType: ctype,
			Size:        len(data),
			Inline:      disp == "inline" || h.Get("Content-Id") != "",
		})
	}
}

// embedInline swaps cid: references in the HTML for data: URLs of the matching parts.
func (c *Content) embedInline(html string) string {
	for cid, part := range c.inline {
		url := "data:" + part.contentType + ";base64," + base64.StdEncoding.EncodeToString(part.data)
		html = strings.ReplaceAll(html, "cid:"+cid, url)
	}
	return html
}

// toUTF8 converts a decoded body to UTF-8. UTF-8 and ASCII pass through; ISO-8859-1 and
// Windows-1252, the common legacy charsets, are converted; anything else is passed through
// as is (invalid bytes are shown as U+FFFD by the browser).
func toUTF8(data []byte, charset string) string {
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "iso-8859-1", "latin1", "latin-1", "windows-1252", "cp1252", "iso-8859-15":
		if !utf8.Valid(data) {
			return latin1(data)
		}
	}
	return string(data)
}

func latin1(data []byte) string {
	runes := make([]rune, len(data))
	for i, b := range data {
		runes[i] = rune(b)
	}
	return string(runes)
}

func charsetReader(charset string, input io.Reader) (io.Reader, error) {
	switch strings.ToLower(charset) {
	case "utf-8", "us-ascii", "ascii":
		return input, nil
	case "iso-8859-1", "latin1", "windows-1252", "cp1252", "iso-8859-15":
		b, err := io.ReadAll(input)
		if err != nil {
			return nil, err
		}
		return strings.NewReader(latin1(b)), nil
	}
	return nil, fmt.Errorf("unhandled charset %q", charset)
}
