package mime

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"io"
	stdmime "mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"sort"
	"strings"
)

// RewriteHTMLParts applies fn to every text/html body part of a message (not to attached .html
// files) and returns the message with those parts replaced. The top-level headers are kept
// byte for byte; parts are re-encoded with their original transfer encoding. When nothing
// changes, or the message cannot be read, the original bytes are returned unchanged.
func RewriteHTMLParts(raw []byte, fn func(html string) string) ([]byte, error) {
	headerEnd, sepLen := headerBoundary(raw)
	if headerEnd < 0 {
		return raw, nil
	}
	hdr, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(raw[:headerEnd+sepLen]))).ReadMIMEHeader()
	if err != nil && err != io.EOF {
		return raw, err
	}
	body, changed, err := rewriteEntity(hdr, raw[headerEnd+sepLen:], fn)
	if err != nil || !changed {
		return raw, err
	}
	out := make([]byte, 0, len(raw)+len(body))
	out = append(out, raw[:headerEnd+sepLen]...)
	out = append(out, body...)
	return out, nil
}

// headerBoundary finds the blank line that ends the headers: its index and separator length.
func headerBoundary(raw []byte) (int, int) {
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		return i, 4
	}
	if i := bytes.Index(raw, []byte("\n\n")); i >= 0 {
		return i, 2
	}
	return -1, 0
}

func rewriteEntity(hdr textproto.MIMEHeader, body []byte, fn func(string) string) ([]byte, bool, error) {
	ct := hdr.Get("Content-Type")
	if ct == "" {
		return body, false, nil
	}
	mediaType, params, err := stdmime.ParseMediaType(ct)
	if err != nil {
		return body, false, nil
	}

	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return body, false, nil
		}
		return rewriteMultipart(body, boundary, fn)
	}

	if mediaType != "text/html" {
		return body, false, nil
	}
	if disp, _, err := stdmime.ParseMediaType(hdr.Get("Content-Disposition")); err == nil && disp == "attachment" {
		return body, false, nil
	}

	cte := strings.ToLower(strings.TrimSpace(hdr.Get("Content-Transfer-Encoding")))
	decoded, err := decodeBody(body, cte)
	if err != nil {
		return body, false, nil
	}
	rewritten := fn(string(decoded))
	if rewritten == string(decoded) {
		return body, false, nil
	}
	return encodeBody([]byte(rewritten), cte), true, nil
}

func rewriteMultipart(body []byte, boundary string, fn func(string) string) ([]byte, bool, error) {
	r := multipart.NewReader(bytes.NewReader(body), boundary)
	var out bytes.Buffer
	changedAny := false
	for {
		p, err := r.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return body, false, err
		}
		partBody, err := io.ReadAll(p)
		if err != nil {
			return body, false, err
		}
		newBody, changed, err := rewriteEntity(p.Header, partBody, fn)
		if err != nil {
			return body, false, err
		}
		changedAny = changedAny || changed

		out.WriteString("--" + boundary + "\r\n")
		writeHeader(&out, p.Header)
		out.WriteString("\r\n")
		out.Write(newBody)
		out.WriteString("\r\n")
	}
	if !changedAny {
		return body, false, nil
	}
	out.WriteString("--" + boundary + "--\r\n")
	return out.Bytes(), true, nil
}

func writeHeader(b *bytes.Buffer, h textproto.MIMEHeader) {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			b.WriteString(k + ": " + v + "\r\n")
		}
	}
}

func decodeBody(body []byte, cte string) ([]byte, error) {
	switch cte {
	case "base64":
		clean := bytes.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, body)
		return io.ReadAll(base64Decoder(clean))
	case "quoted-printable":
		return io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
	default:
		return body, nil
	}
}

func encodeBody(data []byte, cte string) []byte {
	switch cte {
	case "base64":
		return bytes.TrimRight(wrapBase64(data), "\r\n")
	case "quoted-printable":
		var b bytes.Buffer
		w := quotedprintable.NewWriter(&b)
		_, _ = w.Write(data)
		_ = w.Close()
		return b.Bytes()
	default:
		return data
	}
}

func base64Decoder(b []byte) io.Reader {
	return base64.NewDecoder(base64.StdEncoding, bytes.NewReader(b))
}
