package mime

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestExtractMultipartMessage(t *testing.T) {
	img := base64.StdEncoding.EncodeToString([]byte("\x89PNG fake"))
	raw := "From: =?UTF-8?B?w4lxdWlwZQ==?= <team@example.com>\r\n" +
		"To: user@example.org\r\nSubject: =?UTF-8?Q?Caf=C3=A9_news?=\r\nX-Campaign: spring\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n" +
		"--outer\r\nContent-Type: multipart/related; boundary=\"rel\"\r\n\r\n" +
		"--rel\r\nContent-Type: multipart/alternative; boundary=\"alt\"\r\n\r\n" +
		"--alt\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nCaf=C3=A9 is open\r\n" +
		"--alt\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		base64.StdEncoding.EncodeToString([]byte(`<p>Hi <img src="cid:logo@x"></p>`)) + "\r\n" +
		"--alt--\r\n" +
		"--rel\r\nContent-Type: image/png\r\nContent-ID: <logo@x>\r\nContent-Transfer-Encoding: base64\r\n\r\n" + img + "\r\n" +
		"--rel--\r\n" +
		"--outer\r\nContent-Type: application/pdf; name=\"invoice.pdf\"\r\nContent-Disposition: attachment; filename=\"invoice.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		base64.StdEncoding.EncodeToString([]byte("%PDF-1.4 tiny")) + "\r\n--outer--\r\n"

	c, err := Extract([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if c.Text != "Café is open\r\n" && strings.TrimSpace(c.Text) != "Café is open" {
		t.Fatalf("text: %q", c.Text)
	}
	if !strings.Contains(c.HTML, `src="data:image/png;base64,`) {
		t.Fatalf("inline image not embedded: %q", c.HTML)
	}
	var subject, from, campaign string
	for _, h := range c.Headers {
		switch h.Name {
		case "Subject":
			subject = h.Value
		case "From":
			from = h.Value
		case "X-Campaign":
			campaign = h.Value
		}
	}
	if subject != "Café news" || !strings.HasPrefix(from, "Équipe") || campaign != "spring" {
		t.Fatalf("headers not decoded: subject=%q from=%q x=%q", subject, from, campaign)
	}
	var pdf *AttachmentInfo
	for i := range c.Attachments {
		if c.Attachments[i].Filename == "invoice.pdf" {
			pdf = &c.Attachments[i]
		}
	}
	if pdf == nil || pdf.Size != len("%PDF-1.4 tiny") || pdf.Inline {
		t.Fatalf("attachments: %+v", c.Attachments)
	}
}

func TestExtractSinglePartLatin1(t *testing.T) {
	c, err := Extract([]byte("Subject: hi\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\r\ncaf\xe9"))
	if err != nil || c.Text != "café" || c.HTML != "" {
		t.Fatalf("got %q %q %v", c.Text, c.HTML, err)
	}
}
