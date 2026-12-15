package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	netsmtp "net/smtp"
	"strings"
	"testing"
	"time"

	gosmtp "github.com/emersion/go-smtp"
	"github.com/senthilnasa/mailvex/core/domain"
	mvxsmtp "github.com/senthilnasa/mailvex/smtp"
)

const sampleDMARCXML = `<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata>
    <org_name>google.com</org_name>
    <email>noreply-dmarc-support@google.com</email>
    <report_id>1234567890</report_id>
    <date_range><begin>1765584000</begin><end>1765670399</end></date_range>
  </report_metadata>
  <policy_published><domain>example.com</domain><adkim>r</adkim><aspf>r</aspf><p>none</p><pct>100</pct></policy_published>
  <record>
    <row><source_ip>203.0.113.10</source_ip><count>40</count>
      <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
    <identifiers><header_from>example.com</header_from></identifiers>
    <auth_results><dkim><domain>example.com</domain><result>pass</result></dkim><spf><domain>bounce.example.com</domain><result>pass</result></spf></auth_results>
  </record>
  <record>
    <row><source_ip>198.51.100.7</source_ip><count>3</count>
      <policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>
    <identifiers><header_from>example.com</header_from></identifiers>
    <auth_results><spf><domain>spoofer.test</domain><result>fail</result></spf></auth_results>
  </record>
</feedback>`

func gzipBase64(t *testing.T, s string) string {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(s))
	_ = zw.Close()
	enc := base64.StdEncoding.EncodeToString(buf.Bytes())
	var lines []string
	for len(enc) > 76 {
		lines = append(lines, enc[:76])
		enc = enc[76:]
	}
	return strings.Join(append(lines, enc), "\r\n")
}

// A mailbox provider mails a gzipped aggregate report to dmarc-reports@<platform>; it is stored
// under the reported domain and shown with totals per source.
func TestDMARCAggregateReportsAreReceivedAndListed(t *testing.T) {
	server, repo, _, tenantID, userID := setupPhase4TestEnvironment(t)
	ctx := context.Background()
	sess := sessionFor(t, server, userID)
	doms, _ := repo.ListDomains(ctx, tenantID)
	dom := doms[0]

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	in := gosmtp.NewServer(mvxsmtp.NewBackend(repo, server.IngestEngine()))
	in.Domain = "mx.platform.test"
	go func() { _ = in.Serve(ln) }()
	defer in.Close()

	report := "From: noreply-dmarc-support@google.com\r\nTo: dmarc-reports@mx.platform.test\r\n" +
		"Subject: Report domain: example.com Submitter: google.com Report-ID: 1234567890\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"zz\"\r\n\r\n" +
		"--zz\r\nContent-Type: text/plain\r\n\r\nThis is an aggregate report.\r\n" +
		"--zz\r\nContent-Type: application/gzip; name=\"google.com!example.com!1765584000!1765670399.xml.gz\"\r\n" +
		"Content-Transfer-Encoding: base64\r\nContent-Disposition: attachment\r\n\r\n" +
		gzipBase64(t, sampleDMARCXML) + "\r\n--zz--\r\n"
	send := func() {
		if err := netsmtp.SendMail(ln.Addr().String(), nil, "noreply-dmarc-support@google.com", []string{"dmarc-reports@mx.platform.test"}, []byte(report)); err != nil {
			t.Fatalf("delivering the report: %v", err)
		}
	}
	send()
	send() // a re-sent report replaces the first rather than doubling the counts

	w := callAPI(t, server, "GET", "/v1/domains/"+dom.ID+"/dmarc-reports", sess, tenantID, "")
	if w.Code != 200 {
		t.Fatalf("list reports: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		Data    []domain.DMARCReport `json:"data"`
		Totals  map[string]int       `json:"totals"`
		Sources []struct {
			SourceIP string `json:"source_ip"`
			Messages int    `json:"messages"`
			Failed   int    `json:"failed"`
		} `json:"sources"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if len(out.Data) != 1 || out.Data[0].OrgName != "google.com" || out.Data[0].Policy != "none" {
		t.Fatalf("expected one google.com report, got %+v", out.Data)
	}
	if out.Totals["messages"] != 43 || out.Totals["passed"] != 40 || out.Totals["failed"] != 3 {
		t.Fatalf("totals: %v", out.Totals)
	}
	if len(out.Sources) != 2 || out.Sources[0].SourceIP != "203.0.113.10" || out.Sources[1].Failed != 3 {
		t.Fatalf("sources: %+v", out.Sources)
	}

	// Another tenant cannot read them.
	other := addMember(t, ctx, server, "tenant_other", "usr_other", "other@x.test", "role_tenant_owner")
	if w := callAPI(t, server, "GET", "/v1/domains/"+dom.ID+"/dmarc-reports", other, "tenant_other", ""); w.Code != 404 && w.Code != 403 {
		t.Fatalf("another tenant read the reports: %d", w.Code)
	}
}

// The TLS-ask endpoint approves certificates only for verified track.<domain> hosts.
func TestTLSAskOnlyForVerifiedTrackingHosts(t *testing.T) {
	server, repo, _, tenantID, _ := setupPhase4TestEnvironment(t)
	ctx := context.Background()
	doms, _ := repo.ListDomains(ctx, tenantID)
	dom := doms[0]
	ask := func(host string) int {
		return callAPI(t, server, "GET", "/internal/tls/ask?domain="+host, "", "", "").Code
	}
	if c := ask("track." + dom.Name); c != 404 {
		t.Fatalf("unverified tracking host approved: %d", c)
	}
	_ = repo.SaveDNSRecords(ctx, dom.ID, []*domain.DNSRecord{{ID: "t1", DomainID: dom.ID, RecordType: "CNAME",
		Name: "track." + dom.Name, ExpectedValue: "track.mx.platform.test", Status: "pass", CreatedAt: time.Now().UTC()}})
	if c := ask("track." + dom.Name); c != 200 {
		t.Fatalf("verified tracking host refused: %d", c)
	}
	for _, host := range []string{dom.Name, "track.unknown.test", "evil.track." + dom.Name} {
		if c := ask(host); c != 404 {
			t.Fatalf("%s approved: %d", host, c)
		}
	}
}
