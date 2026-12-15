package reports

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

const tinyReport = `<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0"><report_metadata><org_name>Outlook.com</org_name><report_id>r-1</report_id>
<date_range><begin>1700000000</begin><end>1700086400</end></date_range></report_metadata>
<policy_published><domain>Example.COM</domain><p>quarantine</p></policy_published>
<record><row><source_ip>192.0.2.1</source_ip><count>5</count><policy_evaluated><disposition>quarantine</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>
<identifiers><header_from>example.com</header_from></identifiers></record></feedback>`

func TestParseDMARCAggregateFormats(t *testing.T) {
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	f, _ := zw.Create("outlook.com!example.com!1700000000!1700086400.xml")
	_, _ = f.Write([]byte(tinyReport))
	_ = zw.Close()

	cases := map[string]string{
		"zip attachment": "Subject: Report\r\nMIME-Version: 1.0\r\nContent-Type: application/zip; name=\"r.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
			base64.StdEncoding.EncodeToString(zbuf.Bytes()) + "\r\n",
		"plain xml body": "Subject: Report\r\nContent-Type: text/xml\r\n\r\n" + tinyReport,
	}
	for name, raw := range cases {
		rep, err := ParseDMARCAggregate([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if rep.Domain != "example.com" || rep.OrgName != "Outlook.com" || rep.Messages != 5 || rep.Failed != 5 || rep.Quarantine != 5 {
			t.Fatalf("%s: parsed %+v", name, rep)
		}
	}

	if _, err := ParseDMARCAggregate([]byte("Subject: hi\r\nContent-Type: text/plain\r\n\r\nnot a report")); err != ErrNoDMARCReport {
		t.Fatalf("plain mail: got %v", err)
	}

	// A zip that expands past the cap is refused rather than read into memory.
	var big bytes.Buffer
	bw := zip.NewWriter(&big)
	bf, _ := bw.Create("huge.xml")
	_, _ = bf.Write([]byte("<feedback>" + strings.Repeat(" ", maxDMARCXML+10)))
	_ = bw.Close()
	raw := "Content-Type: application/zip\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(big.Bytes())
	if _, err := ParseDMARCAggregate([]byte(raw)); err == nil {
		t.Fatal("oversized report accepted")
	}
}
