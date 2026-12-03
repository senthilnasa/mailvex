package mime

import (
	"bytes"
	"encoding/base64"
	"io"
	stdmime "mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
)

type parsedPart struct {
	contentType string
	disposition string
	contentID   string
	filename    string
	body        []byte
}

// walk flattens the leaf parts of a MIME entity, decoding base64 bodies.
func walk(t *testing.T, contentType string, body io.Reader, cte, disp, cid string) []parsedPart {
	t.Helper()
	mt, params, err := stdmime.ParseMediaType(contentType)
	if err != nil {
		t.Fatalf("bad content type %q: %v", contentType, err)
	}
	if strings.HasPrefix(mt, "multipart/") {
		var out []parsedPart
		r := multipart.NewReader(body, params["boundary"])
		for {
			p, err := r.NextRawPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("reading part: %v", err)
			}
			out = append(out, walk(t, p.Header.Get("Content-Type"), p, p.Header.Get("Content-Transfer-Encoding"), p.Header.Get("Content-Disposition"), p.Header.Get("Content-Id"))...)
		}
		return out
	}
	data, _ := io.ReadAll(body)
	if strings.EqualFold(cte, "base64") {
		data, err = io.ReadAll(base64.NewDecoder(base64.StdEncoding, bytes.NewReader(bytes.ReplaceAll(data, []byte("\r\n"), nil))))
		if err != nil {
			t.Fatalf("bad base64: %v", err)
		}
	}
	filename := ""
	if disp != "" {
		if _, dp, err := stdmime.ParseMediaType(disp); err == nil {
			filename = dp["filename"]
		}
	}
	return []parsedPart{{contentType: mt, disposition: disp, contentID: cid, filename: filename, body: data}}
}

func TestBuildWithAttachmentsDeliversTheFiles(t *testing.T) {
	pdf := bytes.Repeat([]byte("%PDF-1.4 binary \x00\x01\x02\xff "), 50)
	logo := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}

	raw := Build(BuildOptions{
		From:     "admissions@example.org",
		FromName: "Krea Admissions",
		To:       "parent@example.com",
		ReplyTo:  "queries@example.org",
		Subject:  "Your receipt",
		BodyText: "Receipt attached.",
		BodyHTML: `<p>Receipt attached.</p><img src="cid:logo">`,
		Headers:  map[string]string{"X-Krea-Message": "01ABC"},
		Attachments: []Attachment{
			{Filename: "receipt (1).pdf", ContentType: "application/pdf", Content: pdf},
			{Filename: "logo.png", ContentType: "image/png", Content: logo, ContentID: "logo"},
			{Filename: "../../naïve file.txt", ContentType: "bogus\r\nX-Evil: 1", Content: []byte("hi")},
		},
	})

	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("built message does not parse: %v\n%s", err, raw)
	}
	if got := msg.Header.Get("Reply-To"); got != "queries@example.org" {
		t.Errorf("Reply-To = %q", got)
	}
	if got := msg.Header.Get("X-Krea-Message"); got != "01ABC" {
		t.Errorf("X-Krea-Message = %q", got)
	}
	if from, err := mail.ParseAddress(msg.Header.Get("From")); err != nil || from.Name != "Krea Admissions" || from.Address != "admissions@example.org" {
		t.Errorf("From = %q (%v)", msg.Header.Get("From"), err)
	}
	if msg.Header.Get("X-Evil") != "" || strings.Contains(string(raw), "\r\nX-Evil:") {
		t.Errorf("attachment content type injected a header:\n%s", raw)
	}
	if !strings.HasPrefix(msg.Header.Get("Content-Type"), "multipart/mixed") {
		t.Fatalf("expected multipart/mixed, got %q", msg.Header.Get("Content-Type"))
	}

	parts := walk(t, msg.Header.Get("Content-Type"), msg.Body, "", "", "")
	if len(parts) != 5 {
		t.Fatalf("expected 5 leaf parts (text, html, inline logo, pdf, txt), got %d", len(parts))
	}
	if parts[0].contentType != "text/plain" || parts[1].contentType != "text/html" {
		t.Errorf("unexpected body parts: %q, %q", parts[0].contentType, parts[1].contentType)
	}
	if parts[2].contentID != "<logo>" || !bytes.Equal(parts[2].body, logo) || !strings.HasPrefix(parts[2].disposition, "inline") {
		t.Errorf("inline logo wrong: cid=%q disp=%q", parts[2].contentID, parts[2].disposition)
	}
	if parts[3].filename != "receipt (1).pdf" || parts[3].contentType != "application/pdf" || !bytes.Equal(parts[3].body, pdf) {
		t.Errorf("pdf attachment wrong: %q %q len=%d", parts[3].filename, parts[3].contentType, len(parts[3].body))
	}
	if parts[4].filename != "naïve file.txt" || parts[4].contentType != "application/octet-stream" || string(parts[4].body) != "hi" {
		t.Errorf("txt attachment wrong: %q %q %q", parts[4].filename, parts[4].contentType, parts[4].body)
	}
}

func TestBuildWithoutAttachmentsIsUnchanged(t *testing.T) {
	raw := string(Build(BuildOptions{From: "a@example.org", To: "b@example.com", Subject: "Hi", BodyText: "Hello"}))
	if !strings.Contains(raw, "From: a@example.org\r\n") || !strings.Contains(raw, "Content-Type: text/plain; charset=UTF-8\r\n") {
		t.Fatalf("unexpected plain message:\n%s", raw)
	}
	if strings.Contains(raw, "multipart") || strings.Contains(raw, "Reply-To") {
		t.Fatalf("plain message should have no multipart or Reply-To:\n%s", raw)
	}
}

func TestWrapBase64LineLength(t *testing.T) {
	out := wrapBase64(bytes.Repeat([]byte{0xAB}, 1000))
	for _, line := range strings.Split(strings.TrimRight(string(out), "\r\n"), "\r\n") {
		if len(line) > 76 {
			t.Fatalf("base64 line longer than 76: %d", len(line))
		}
	}
}
