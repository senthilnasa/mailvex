package dns

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/senthilnasa/mailvex/core/domain"
)

func testRecords() []Record {
	dom := &domain.Domain{ID: "dom_1", Name: "example.com", OwnershipToken: "tok123"}
	dkim := &domain.DKIMKey{Selector: "mvx", PublicKey: strings.Repeat("A", 392)} // RSA-2048 size
	return RequiredRecords(dom, dkim, "mail.platform.net")
}

func TestExportBINDRoundTrips(t *testing.T) {
	recs := testRecords()
	zone := ExportBIND("example.com", recs, time.Unix(0, 0))
	text := string(zone)

	// The DKIM value is longer than 255 bytes, so it must be split into quoted strings.
	if !strings.Contains(text, `" "`) {
		t.Fatalf("long TXT not split into 255-byte strings:\n%s", text)
	}
	if !strings.Contains(text, "bounce.example.com.\t3600\tIN\tMX\t10 mail.platform.net.") {
		t.Fatalf("bounce MX missing or malformed:\n%s", text)
	}

	parsed, err := ParseZone(zone, "", "example.com")
	if err != nil {
		t.Fatalf("parse own export: %v", err)
	}
	checks := CompareZone(recs, parsed, "mail.platform.net")
	for _, c := range checks {
		if c.Status != "present" {
			t.Fatalf("record %s %s not found after round trip: %+v", c.Type, c.Name, c)
		}
	}
}

func TestParseBINDProviderExport(t *testing.T) {
	zone := `$ORIGIN example.com.
$TTL 300
@        IN  SOA ns1.example.com. admin.example.com. ( 2024010101 7200 3600 1209600 300 )
@        300 IN TXT "v=spf1 include:_spf.google.com ~all"
@            IN MX 10 aspmx.l.google.com.
mvx._domainkey IN TXT ( "v=DKIM1; k=rsa; "
                        "p=ABC" ) ; split across lines
_dmarc   IN  TXT "v=DMARC1; p=quarantine"
www      IN  CNAME example.com.
`
	recs, err := ParseZone([]byte(zone), "", "")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	find := func(name, typ string) *Record {
		for i := range recs {
			if recs[i].Name == name && recs[i].Type == typ {
				return &recs[i]
			}
		}
		return nil
	}
	if r := find("mvx._domainkey.example.com", "TXT"); r == nil || r.Value != "v=DKIM1; k=rsa; p=ABC" {
		t.Fatalf("multi-line DKIM not joined: %+v", r)
	}
	if r := find("example.com", "MX"); r == nil || r.Priority != 10 || r.Value != "aspmx.l.google.com" {
		t.Fatalf("MX at @ wrong: %+v", r)
	}
	if r := find("www.example.com", "CNAME"); r == nil || r.Value != "example.com" {
		t.Fatalf("relative CNAME wrong: %+v", r)
	}
}

func TestCompareZoneSuggestsSPFMergeAndKeepsDMARC(t *testing.T) {
	zone := []Record{
		{Type: "TXT", Name: "example.com", Value: "v=spf1 include:_spf.google.com ~all"},
		{Type: "TXT", Name: "_dmarc.example.com", Value: "v=DMARC1; p=reject"},
	}
	checks := CompareZone(testRecords(), zone, "mail.platform.net")
	got := map[string]ImportCheck{}
	for _, c := range checks {
		got[c.Purpose] = c
	}
	spf := got[PurposeSPF]
	if spf.Status != "mismatch" || spf.Suggested != "v=spf1 include:_spf.google.com include:mail.platform.net ~all" {
		t.Fatalf("SPF merge suggestion wrong: %+v", spf)
	}
	if got[PurposeDMARC].Status != "present" {
		t.Fatalf("existing DMARC policy should count as present: %+v", got[PurposeDMARC])
	}
	if got[PurposeOwnership].Status != "missing" || got[PurposeDKIM].Status != "missing" {
		t.Fatalf("absent records should be missing: %+v %+v", got[PurposeOwnership], got[PurposeDKIM])
	}
}

func TestParseCSVAndCloudflareJSON(t *testing.T) {
	csvRecs, err := ParseZone([]byte("Type,Name,Content,Priority\nMX,bounce.example.com,mail.platform.net.,10\nTXT,example.com,\"\"\"v=spf1 -all\"\"\"\n"), "", "")
	if err != nil || len(csvRecs) != 2 {
		t.Fatalf("csv: %v %+v", err, csvRecs)
	}
	if csvRecs[0].Value != "mail.platform.net" || csvRecs[0].Priority != 10 || csvRecs[1].Value != "v=spf1 -all" {
		t.Fatalf("csv values not normalised: %+v", csvRecs)
	}
	cf := `{"success":true,"result":[{"id":"1","type":"TXT","name":"example.com","content":"\"v=spf1 -all\""}]}`
	jsRecs, err := ParseZone([]byte(cf), "", "")
	if err != nil || len(jsRecs) != 1 || jsRecs[0].Value != "v=spf1 -all" {
		t.Fatalf("cloudflare json: %v %+v", err, jsRecs)
	}
}

func TestMergeSPF(t *testing.T) {
	cases := map[string]string{
		"":                           "v=spf1 include:h.net -all",
		"v=spf1 -all":                "v=spf1 include:h.net -all",
		"v=spf1 ip4:1.2.3.4 ~all":    "v=spf1 ip4:1.2.3.4 include:h.net ~all",
		"v=spf1 redirect=_spf.x.com": "v=spf1 include:h.net redirect=_spf.x.com",
		"v=spf1 include:h.net -all":  "v=spf1 include:h.net -all",
		"v=spf1 a mx":                "v=spf1 a mx include:h.net",
	}
	for in, want := range cases {
		if got := MergeSPF(in, "h.net"); got != want {
			t.Errorf("MergeSPF(%q) = %q, want %q", in, got, want)
		}
	}
}

// fakeCloudflare is an in-memory Cloudflare v4 API with one zone.
type fakeCloudflare struct {
	mu      sync.Mutex
	records []ProviderRecord
	writes  int
	nextID  int
}

func (f *fakeCloudflare) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer good-token" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}]}`)
			return
		}
		ok := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": v}) }
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			if r.URL.Query().Get("name") == "example.com" {
				ok([]map[string]string{{"id": "zone1", "name": "example.com"}})
			} else {
				ok([]any{})
			}
		case r.Method == http.MethodGet && r.URL.Path == "/zones/zone1/dns_records":
			var out []ProviderRecord
			for _, rec := range f.records {
				if rec.Name == r.URL.Query().Get("name") {
					out = append(out, rec)
				}
			}
			ok(out)
		case r.Method == http.MethodPost && r.URL.Path == "/zones/zone1/dns_records":
			var b cfRecordBody
			_ = json.NewDecoder(r.Body).Decode(&b)
			if b.Type == "CNAME" && (b.Proxied == nil || *b.Proxied) {
				t.Errorf("CNAME %s must be created unproxied", b.Name)
			}
			f.nextID++
			rec := ProviderRecord{ID: string(rune('a' + f.nextID)), Type: b.Type, Name: b.Name, Content: b.Content, TTL: b.TTL}
			if b.Priority != nil {
				rec.Priority = *b.Priority
			}
			f.records = append(f.records, rec)
			f.writes++
			ok(rec)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/zones/zone1/dns_records/"):
			id := strings.TrimPrefix(r.URL.Path, "/zones/zone1/dns_records/")
			var b cfRecordBody
			_ = json.NewDecoder(r.Body).Decode(&b)
			for i := range f.records {
				if f.records[i].ID == id {
					f.records[i].Content = b.Content
				}
			}
			f.writes++
			ok(map[string]string{"id": id})
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":7003,"message":"no route"}]}`)
		}
	})
}

func TestPushRecordsToCloudflare(t *testing.T) {
	fake := &fakeCloudflare{records: []ProviderRecord{
		{ID: "spf", Type: "TXT", Name: "example.com", Content: `"v=spf1 include:_spf.google.com ~all"`},
		{ID: "dmarc", Type: "TXT", Name: "_dmarc.example.com", Content: "v=DMARC1; p=reject"},
	}}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()

	cf := NewCloudflare("good-token")
	cf.BaseURL = srv.URL
	ctx := context.Background()
	recs := testRecords()

	// Dry run: a plan, no writes.
	plan, err := PushRecords(ctx, cf, "cloudflare", "example.com", recs, "mail.platform.net", true)
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if fake.writes != 0 {
		t.Fatalf("dry run wrote %d records", fake.writes)
	}
	actions := map[string]string{}
	for _, c := range plan.Changes {
		actions[c.Record.Purpose] = c.Action
	}
	want := map[string]string{
		PurposeOwnership: "create", PurposeSPF: "update", PurposeDKIM: "create", PurposeDMARC: "unchanged",
		PurposeBounceMX: "create", PurposeBounceSPF: "create", PurposeTracking: "create",
	}
	for p, a := range want {
		if actions[p] != a {
			t.Errorf("%s: action %q, want %q", p, actions[p], a)
		}
	}

	// Real push, then a second push changes nothing.
	res, err := PushRecords(ctx, cf, "cloudflare", "example.com", recs, "mail.platform.net", false)
	if err != nil || res.Errors != 0 {
		t.Fatalf("push: %v %+v", err, res)
	}
	for _, r := range fake.records {
		if r.ID == "spf" && r.Content != "v=spf1 include:_spf.google.com include:mail.platform.net ~all" {
			t.Fatalf("SPF not merged: %q", r.Content)
		}
		if r.ID == "dmarc" && r.Content != "v=DMARC1; p=reject" {
			t.Fatalf("existing DMARC policy was changed: %q", r.Content)
		}
	}
	writes := fake.writes
	again, err := PushRecords(ctx, cf, "cloudflare", "example.com", recs, "mail.platform.net", false)
	if err != nil || fake.writes != writes {
		t.Fatalf("second push should be a no-op: err=%v writes %d -> %d (%+v)", err, writes, fake.writes, again.Changes)
	}

	// A bad token is reported, not swallowed.
	bad := NewCloudflare("bad")
	bad.BaseURL = srv.URL
	if _, err := PushRecords(ctx, bad, "cloudflare", "example.com", recs, "mail.platform.net", true); err == nil || !strings.Contains(err.Error(), "refused the token") {
		t.Fatalf("expected token error, got %v", err)
	}
}
