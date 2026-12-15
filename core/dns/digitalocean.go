package dns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DigitalOceanAPIBase is DigitalOcean's v2 API; tests point a client at a local server instead.
const DigitalOceanAPIBase = "https://api.digitalocean.com/v2"

// DigitalOcean publishes records with a DigitalOcean personal access token that has read and
// write access to Domains. The token is used for the one request and never stored.
//
// DigitalOcean names records relative to the zone ("@" for the apex, "bounce" for
// bounce.example.com); this client converts to and from the absolute names PushRecords uses.
type DigitalOcean struct {
	Token   string
	BaseURL string
	Client  *http.Client
}

func NewDigitalOcean(token string) *DigitalOcean {
	return &DigitalOcean{Token: strings.TrimSpace(token), BaseURL: DigitalOceanAPIBase, Client: &http.Client{Timeout: 20 * time.Second}}
}

// errNotFound is a 404 from the provider: for zone lookups, "try the parent".
var errNotFound = errors.New("not found")

func (d *DigitalOcean) do(ctx context.Context, method, path string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(d.BaseURL, "/")+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+d.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.Client.Do(req)
	if err != nil {
		return fmt.Errorf("digitalocean: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		var e struct {
			ID      string `json:"id"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &e)
		msg := e.Message
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		switch resp.StatusCode {
		case http.StatusNotFound:
			return errNotFound
		case http.StatusUnauthorized, http.StatusForbidden:
			return fmt.Errorf("digitalocean refused the token: %s", msg)
		}
		return fmt.Errorf("digitalocean: %s", msg)
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// FindZone tries domainName and each parent until the account holds a domain by that name.
func (d *DigitalOcean) FindZone(ctx context.Context, domainName string) (string, string, error) {
	if d.Token == "" {
		return "", "", errors.New("a DigitalOcean API token is required")
	}
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(domainName), "."), ".")
	for i := 0; i < len(labels)-1; i++ {
		candidate := strings.Join(labels[i:], ".")
		var out struct {
			Domain struct {
				Name string `json:"name"`
			} `json:"domain"`
		}
		err := d.do(ctx, http.MethodGet, "/domains/"+url.PathEscape(candidate), nil, &out)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			return "", "", err
		}
		name := out.Domain.Name
		if name == "" {
			name = candidate
		}
		return name, name, nil // DigitalOcean identifies a zone by its name
	}
	return "", "", fmt.Errorf("no DigitalOcean domain for %s is visible to this token (it needs read and write access to Domains)", domainName)
}

type doRecord struct {
	ID       int64  `json:"id,omitempty"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	Data     string `json:"data"`
	Priority *int   `json:"priority,omitempty"`
	TTL      int    `json:"ttl,omitempty"`
}

func (d *DigitalOcean) ListRecords(ctx context.Context, zone, name string) ([]ProviderRecord, error) {
	fqdn := strings.TrimSuffix(strings.ToLower(name), ".")
	var out []ProviderRecord
	path := fmt.Sprintf("/domains/%s/records?per_page=200&name=%s", url.PathEscape(zone), url.QueryEscape(fqdn))
	for path != "" {
		var page struct {
			Records []doRecord `json:"domain_records"`
			Links   struct {
				Pages struct {
					Next string `json:"next"`
				} `json:"pages"`
			} `json:"links"`
		}
		if err := d.do(ctx, http.MethodGet, path, nil, &page); err != nil {
			return nil, err
		}
		for _, r := range page.Records {
			pr := ProviderRecord{ID: strconv.FormatInt(r.ID, 10), Type: r.Type, Name: absoluteName(r.Name, zone), Content: r.Data, TTL: r.TTL}
			if r.Priority != nil {
				pr.Priority = *r.Priority
			}
			if t := strings.ToUpper(r.Type); (t == "CNAME" || t == "MX") && r.Data == "@" {
				pr.Content = zone
			}
			if pr.Name == fqdn { // the name filter is a hint; never act on another name's records
				out = append(out, pr)
			}
		}
		path = ""
		if next := page.Links.Pages.Next; next != "" {
			if u, err := url.Parse(next); err == nil {
				base, _ := url.Parse(d.BaseURL)
				path = strings.TrimPrefix(u.Path, strings.TrimRight(base.Path, "/"))
				if u.RawQuery != "" {
					path += "?" + u.RawQuery
				}
			}
		}
	}
	return out, nil
}

// absoluteName turns DigitalOcean's relative record name into a full one.
func absoluteName(rel, zone string) string {
	rel = strings.TrimSuffix(strings.ToLower(rel), ".")
	zone = strings.TrimSuffix(strings.ToLower(zone), ".")
	switch {
	case rel == "@" || rel == "":
		return zone
	case rel == zone || strings.HasSuffix(rel, "."+zone):
		return rel
	}
	return rel + "." + zone
}

// relativeName is the name DigitalOcean expects: "@" for the apex, else the part before the zone.
func relativeName(fqdn, zone string) string {
	fqdn = strings.TrimSuffix(strings.ToLower(fqdn), ".")
	zone = strings.TrimSuffix(strings.ToLower(zone), ".")
	if fqdn == zone {
		return "@"
	}
	return strings.TrimSuffix(fqdn, "."+zone)
}

func doBody(r ProviderRecord, zone string) doRecord {
	b := doRecord{Type: strings.ToUpper(r.Type), Name: relativeName(r.Name, zone), Data: r.Content, TTL: r.TTL}
	if b.TTL < 30 {
		b.TTL = DefaultTTL
	}
	switch b.Type {
	case "MX":
		p := r.Priority
		b.Priority = &p
		b.Data = strings.TrimSuffix(b.Data, ".") + "."
	case "CNAME":
		b.Data = strings.TrimSuffix(b.Data, ".") + "."
	}
	return b
}

func (d *DigitalOcean) CreateRecord(ctx context.Context, zone string, r ProviderRecord) error {
	return d.do(ctx, http.MethodPost, fmt.Sprintf("/domains/%s/records", url.PathEscape(zone)), doBody(r, zone), nil)
}

func (d *DigitalOcean) UpdateRecord(ctx context.Context, zone string, r ProviderRecord) error {
	if r.ID == "" || r.ID == "0" {
		return errors.New("digitalocean: record has no ID")
	}
	return d.do(ctx, http.MethodPut, fmt.Sprintf("/domains/%s/records/%s", url.PathEscape(zone), url.PathEscape(r.ID)), doBody(r, zone), nil)
}
