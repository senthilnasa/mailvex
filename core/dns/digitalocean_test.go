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
)

// fakeDigitalOcean mimics the v2 Domains API: records named relative to the zone ("@", "bounce"),
// hostnames with a trailing dot, and the zone looked up by name.
type fakeDigitalOcean struct {
	mu      sync.Mutex
	records []doRecord
	writes  int
	nextID  int64
}

func (f *fakeDigitalOcean) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer good-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"id":"unauthorized","message":"Unable to authenticate you"}`)
			return
		}
		notFound := func() {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"id":"not_found","message":"The resource you were accessing could not be found."}`)
		}
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/domains/") && !strings.Contains(strings.TrimPrefix(r.URL.Path, "/domains/"), "/"):
			if strings.TrimPrefix(r.URL.Path, "/domains/") != "example.com" {
				notFound()
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"domain": map[string]any{"name": "example.com"}})
		case r.Method == http.MethodGet && r.URL.Path == "/domains/example.com/records":
			want := r.URL.Query().Get("name")
			out := []doRecord{}
			for _, rec := range f.records {
				if absoluteName(rec.Name, "example.com") == want {
					out = append(out, rec)
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"domain_records": out, "links": map[string]any{}})
		case r.Method == http.MethodPost && r.URL.Path == "/domains/example.com/records":
			var b doRecord
			_ = json.NewDecoder(r.Body).Decode(&b)
			if strings.Contains(b.Name, "example.com") {
				t.Errorf("record name %q should be relative to the zone", b.Name)
			}
			if (b.Type == "CNAME" || b.Type == "MX") && !strings.HasSuffix(b.Data, ".") {
				t.Errorf("%s data %q needs a trailing dot", b.Type, b.Data)
			}
			if b.Type == "MX" && (b.Priority == nil || *b.Priority != 10) {
				t.Errorf("MX priority not sent")
			}
			f.nextID++
			b.ID = f.nextID
			f.records = append(f.records, b)
			f.writes++
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"domain_record": b})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/domains/example.com/records/"):
			var b doRecord
			_ = json.NewDecoder(r.Body).Decode(&b)
			id := strings.TrimPrefix(r.URL.Path, "/domains/example.com/records/")
			for i := range f.records {
				if id == jsonID(f.records[i].ID) {
					f.records[i].Data = b.Data
				}
			}
			f.writes++
			_ = json.NewEncoder(w).Encode(map[string]any{"domain_record": b})
		default:
			notFound()
		}
	})
}

func jsonID(id int64) string { b, _ := json.Marshal(id); return string(b) }

func TestPushRecordsToDigitalOcean(t *testing.T) {
	fake := &fakeDigitalOcean{nextID: 100, records: []doRecord{
		{ID: 1, Type: "TXT", Name: "@", Data: "v=spf1 include:_spf.google.com ~all"},
		{ID: 2, Type: "MX", Name: "@", Data: "aspmx.l.google.com"}, // the apex keeps its own MX
	}}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()

	do := NewDigitalOcean("good-token")
	do.BaseURL = srv.URL
	ctx := context.Background()
	recs := testRecords()

	// A subdomain finds its parent zone.
	if zone, _, err := do.FindZone(ctx, "mail.example.com"); err != nil || zone != "example.com" {
		t.Fatalf("FindZone: %q %v", zone, err)
	}

	res, err := PushRecords(ctx, do, "digitalocean", "example.com", recs, "mail.platform.net", false)
	if err != nil || res.Errors != 0 {
		t.Fatalf("push: %v %+v", err, res)
	}
	if fake.records[0].Data != "v=spf1 include:_spf.google.com include:mail.platform.net ~all" {
		t.Fatalf("SPF not merged: %q", fake.records[0].Data)
	}
	names := map[string]bool{}
	for _, r := range fake.records {
		names[r.Type+" "+r.Name] = true
	}
	for _, want := range []string{"MX bounce", "TXT bounce", "CNAME track", "TXT _dmarc", "TXT _mailvex-verify"} {
		if !names[want] {
			t.Errorf("missing %s; have %v", want, names)
		}
	}

	writes := fake.writes
	again, err := PushRecords(ctx, do, "digitalocean", "example.com", recs, "mail.platform.net", false)
	if err != nil || fake.writes != writes {
		t.Fatalf("second push should be a no-op: err=%v writes %d -> %d (%+v)", err, writes, fake.writes, again.Changes)
	}

	bad := NewDigitalOcean("bad")
	bad.BaseURL = srv.URL
	if _, err := PushRecords(ctx, bad, "digitalocean", "example.com", recs, "mail.platform.net", true); err == nil || !strings.Contains(err.Error(), "refused the token") {
		t.Fatalf("expected token error, got %v", err)
	}
	if _, err := NewProvider("route53", "x"); err == nil {
		t.Fatal("unknown provider accepted")
	}
	if p, err := NewProvider("digitalocean", "x"); err != nil || p == nil {
		t.Fatalf("NewProvider(digitalocean): %v", err)
	}
}
