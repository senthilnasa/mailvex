package mime

import (
	"bytes"
	"net/mail"
	"strings"
	"testing"
)

func TestRewriteHTMLPartsTouchesOnlyTheHTMLBody(t *testing.T) {
	raw := Build(BuildOptions{
		From: "a@example.org", To: "b@example.com", Subject: "Hi",
		BodyText: "plain <body>",
		BodyHTML: "<html><body><p>Hi</p></body></html>",
		Attachments: []Attachment{
			{Filename: "page.html", ContentType: "text/html", Content: []byte("<html><body>attached</body></html>")},
			{Filename: "r.pdf", ContentType: "application/pdf", Content: []byte("%PDF")},
		},
	})

	out, err := RewriteHTMLParts(raw, func(h string) string {
		return strings.Replace(h, "</body>", "<img src=\"x\"></body>", 1)
	})
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	if _, err := mail.ReadMessage(bytes.NewReader(out)); err != nil {
		t.Fatalf("rewritten message does not parse: %v", err)
	}

	msg, _ := mail.ReadMessage(bytes.NewReader(out))
	parts := walk(t, msg.Header.Get("Content-Type"), msg.Body, "", "", "")
	if len(parts) != 4 {
		t.Fatalf("expected 4 parts, got %d", len(parts))
	}
	if string(parts[0].body) != "plain <body>\r\n" {
		t.Errorf("text part changed: %q", parts[0].body)
	}
	if !strings.Contains(string(parts[1].body), `<img src="x"></body>`) {
		t.Errorf("html body not rewritten: %q", parts[1].body)
	}
	if string(parts[2].body) != "<html><body>attached</body></html>" {
		t.Errorf("attached .html file was rewritten: %q", parts[2].body)
	}
	if string(parts[3].body) != "%PDF" {
		t.Errorf("pdf changed: %q", parts[3].body)
	}
}

func TestRewriteHTMLPartsHandlesEncodingsAndSinglePart(t *testing.T) {
	qp := "From: a@example.org\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n<p>caf=C3=A9</p></body>\r\n"
	out, err := RewriteHTMLParts([]byte(qp), func(h string) string { return strings.Replace(h, "</body>", "<i>t</i></body>", 1) })
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	if !strings.HasPrefix(string(out), "From: a@example.org\r\nContent-Type: text/html; charset=UTF-8\r\n") {
		t.Errorf("top-level headers changed:\n%s", out)
	}
	if !strings.Contains(string(out), "<p>caf=C3=A9</p><i>t</i></body>") {
		t.Errorf("quoted-printable body not rewritten and re-encoded:\n%s", out)
	}

	plain := []byte("From: a@example.org\r\nContent-Type: text/plain\r\n\r\nhello\r\n")
	same, _ := RewriteHTMLParts(plain, func(string) string { return "changed" })
	if !bytes.Equal(same, plain) {
		t.Errorf("plain-text message should be unchanged")
	}
}
