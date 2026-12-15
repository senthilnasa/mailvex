package reports

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"time"

	"github.com/senthilnasa/mailvex/core/domain"
)

// maxDMARCXML caps a decompressed aggregate report. Real reports are kilobytes to a few
// megabytes; the cap stops a small zip or gzip from expanding without limit.
const maxDMARCXML = 20 << 20

// ErrNoDMARCReport means the message carried no DMARC aggregate report.
var ErrNoDMARCReport = errors.New("no DMARC aggregate report in message")

type dmarcFeedback struct {
	Metadata struct {
		OrgName   string `xml:"org_name"`
		Email     string `xml:"email"`
		ReportID  string `xml:"report_id"`
		DateRange struct {
			Begin int64 `xml:"begin"`
			End   int64 `xml:"end"`
		} `xml:"date_range"`
	} `xml:"report_metadata"`
	Policy struct {
		Domain string `xml:"domain"`
		P      string `xml:"p"`
	} `xml:"policy_published"`
	Records []struct {
		Row struct {
			SourceIP  string `xml:"source_ip"`
			Count     int    `xml:"count"`
			Evaluated struct {
				Disposition string `xml:"disposition"`
				DKIM        string `xml:"dkim"`
				SPF         string `xml:"spf"`
			} `xml:"policy_evaluated"`
		} `xml:"row"`
		Identifiers struct {
			HeaderFrom string `xml:"header_from"`
		} `xml:"identifiers"`
		Auth struct {
			DKIM []struct {
				Domain string `xml:"domain"`
				Result string `xml:"result"`
			} `xml:"dkim"`
			SPF []struct {
				Domain string `xml:"domain"`
				Result string `xml:"result"`
			} `xml:"spf"`
		} `xml:"auth_results"`
	} `xml:"record"`
}

// ParseDMARCAggregate reads the aggregate report (RFC 7489 appendix C) a message carries as a
// zip, gzip or plain XML attachment, or as its whole body.
func ParseDMARCAggregate(rawMIME []byte) (*domain.DMARCReport, error) {
	msg, err := mail.ReadMessage(bytes.NewReader(rawMIME))
	if err != nil {
		return nil, fmt.Errorf("reading message: %w", err)
	}
	var found *domain.DMARCReport
	walkErr := walkParts(msg.Header, msg.Body, 0, func(ctype, filename string, body []byte) bool {
		xmlData, ok := reportXML(ctype, filename, body)
		if !ok {
			return false
		}
		rep, err := parseFeedbackXML(xmlData)
		if err != nil {
			return false
		}
		found = rep
		return true
	})
	if found != nil {
		return found, nil
	}
	if walkErr != nil && walkErr != errStop {
		return nil, walkErr
	}
	return nil, ErrNoDMARCReport
}

type headerGetter interface{ Get(string) string }

// walkParts calls fn with each leaf part's decoded body until fn returns true.
func walkParts(h headerGetter, body io.Reader, depth int, fn func(ctype, filename string, body []byte) bool) error {
	if depth > 10 {
		return nil
	}
	ctype, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		ctype = "text/plain"
	}
	if strings.HasPrefix(ctype, "multipart/") && params["boundary"] != "" {
		mr := multipart.NewReader(body, params["boundary"])
		for {
			p, err := mr.NextRawPart()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			if walkParts(p.Header, p, depth+1, fn) == errStop {
				return errStop
			}
		}
	}
	filename := params["name"]
	if _, dp, err := mime.ParseMediaType(h.Get("Content-Disposition")); err == nil && dp["filename"] != "" {
		filename = dp["filename"]
	}
	data, err := io.ReadAll(io.LimitReader(decodeTransfer(h.Get("Content-Transfer-Encoding"), body), maxDMARCXML))
	if err != nil {
		return nil
	}
	if fn(ctype, filename, data) {
		return errStop
	}
	return nil
}

var errStop = errors.New("stop")

func decodeTransfer(enc string, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, &stripSpace{r: r})
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	}
	return r
}

// stripSpace drops the line breaks base64 bodies are wrapped with.
type stripSpace struct{ r io.Reader }

func (s *stripSpace) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	j := 0
	for _, c := range p[:n] {
		if c != '\r' && c != '\n' && c != ' ' && c != '\t' {
			p[j] = c
			j++
		}
	}
	if j == 0 && n > 0 && err == nil {
		return s.Read(p)
	}
	return j, err
}

// reportXML returns the report XML held in one part: decompressing zip or gzip, which most
// reporters use. Parts that are not a report give ok=false.
func reportXML(ctype, filename string, body []byte) ([]byte, bool) {
	name := strings.ToLower(filename)
	switch {
	case bytes.HasPrefix(body, []byte("PK\x03\x04")):
		zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
		if err != nil {
			return nil, false
		}
		for _, f := range zr.File {
			if !strings.HasSuffix(strings.ToLower(f.Name), ".xml") {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return nil, false
			}
			data, err := readCapped(rc)
			rc.Close()
			return data, err == nil
		}
		return nil, false
	case len(body) > 2 && body[0] == 0x1f && body[1] == 0x8b:
		gz, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, false
		}
		defer gz.Close()
		data, err := readCapped(gz)
		return data, err == nil
	case strings.Contains(ctype, "xml") || strings.HasSuffix(name, ".xml") || bytes.Contains(body[:min(len(body), 512)], []byte("<feedback")):
		return body, true
	}
	return nil, false
}

func readCapped(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxDMARCXML+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxDMARCXML {
		return nil, errors.New("report too large")
	}
	return data, nil
}

func parseFeedbackXML(data []byte) (*domain.DMARCReport, error) {
	var fb dmarcFeedback
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	if err := dec.Decode(&fb); err != nil {
		return nil, err
	}
	policyDomain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fb.Policy.Domain), "."))
	if policyDomain == "" || strings.TrimSpace(fb.Metadata.ReportID) == "" {
		return nil, errors.New("report has no domain or report ID")
	}
	rep := &domain.DMARCReport{
		Domain:    policyDomain,
		OrgName:   strings.TrimSpace(fb.Metadata.OrgName),
		ReportID:  strings.TrimSpace(fb.Metadata.ReportID),
		Email:     strings.TrimSpace(fb.Metadata.Email),
		DateBegin: time.Unix(fb.Metadata.DateRange.Begin, 0).UTC(),
		DateEnd:   time.Unix(fb.Metadata.DateRange.End, 0).UTC(),
		Policy:    strings.ToLower(strings.TrimSpace(fb.Policy.P)),
	}
	for _, rec := range fb.Records {
		row := domain.DMARCReportRow{
			SourceIP:    strings.TrimSpace(rec.Row.SourceIP),
			Count:       rec.Row.Count,
			Disposition: strings.ToLower(strings.TrimSpace(rec.Row.Evaluated.Disposition)),
			DKIM:        strings.ToLower(strings.TrimSpace(rec.Row.Evaluated.DKIM)),
			SPF:         strings.ToLower(strings.TrimSpace(rec.Row.Evaluated.SPF)),
			HeaderFrom:  strings.ToLower(strings.TrimSpace(rec.Identifiers.HeaderFrom)),
		}
		if len(rec.Auth.DKIM) > 0 {
			row.DKIMDomain = strings.ToLower(strings.TrimSpace(rec.Auth.DKIM[0].Domain))
		}
		if len(rec.Auth.SPF) > 0 {
			row.SPFDomain = strings.ToLower(strings.TrimSpace(rec.Auth.SPF[0].Domain))
		}
		rep.Rows = append(rep.Rows, row)
		rep.Messages += row.Count
		if row.DKIM == "pass" || row.SPF == "pass" {
			rep.Passed += row.Count
		} else {
			rep.Failed += row.Count
		}
		switch row.Disposition {
		case "quarantine":
			rep.Quarantine += row.Count
		case "reject":
			rep.Rejected += row.Count
		}
	}
	return rep, nil
}

// ProcessDMARCAggregate stores the aggregate report a message carries, under the tenant that
// owns the reported domain. Reports for domains not hosted here are dropped.
func (p *ReportProcessor) ProcessDMARCAggregate(ctx context.Context, rawMIME []byte) (*domain.DMARCReport, error) {
	rep, err := ParseDMARCAggregate(rawMIME)
	if err != nil {
		return nil, err
	}
	dom, err := p.repo.GetDomainByName(ctx, rep.Domain)
	if err != nil || dom == nil {
		return nil, fmt.Errorf("report for %s, which is not a hosted domain", rep.Domain)
	}
	rep.TenantID, rep.DomainID = dom.TenantID, dom.ID
	rep.ReceivedAt = time.Now().UTC()
	if err := p.repo.SaveDMARCReport(ctx, rep); err != nil {
		return nil, err
	}
	return rep, nil
}
