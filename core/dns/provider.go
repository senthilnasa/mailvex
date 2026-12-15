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
	"strings"
	"time"
)

// ProviderRecord is a record as it exists at a DNS provider.
type ProviderRecord struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	Content  string `json:"content"`
	Priority int    `json:"priority,omitempty"`
	TTL      int    `json:"ttl,omitempty"`
}

// Provider is a DNS host Mailvex can publish a domain's records to.
type Provider interface {
	// FindZone returns the zone holding domainName (which may be a subdomain of the zone).
	FindZone(ctx context.Context, domainName string) (zoneID, zoneName string, err error)
	ListRecords(ctx context.Context, zoneID, name string) ([]ProviderRecord, error)
	CreateRecord(ctx context.Context, zoneID string, r ProviderRecord) error
	UpdateRecord(ctx context.Context, zoneID string, r ProviderRecord) error
}

// PushChange is what pushing one record did (or, in a dry run, would do).
type PushChange struct {
	Record   Record `json:"record"`
	Action   string `json:"action"` // create, update, unchanged, skipped, error
	Previous string `json:"previous,omitempty"`
	Message  string `json:"message,omitempty"`
}

// PushResult summarises a push to a provider.
type PushResult struct {
	Provider string       `json:"provider"`
	ZoneID   string       `json:"zone_id"`
	ZoneName string       `json:"zone_name"`
	DryRun   bool         `json:"dry_run"`
	Changes  []PushChange `json:"changes"`
	Errors   int          `json:"errors"`
}

// PushRecords publishes records to a provider, merging with what the zone already holds:
//   - SPF: an existing v=spf1 record gets include:<host> added (never a second SPF record);
//   - DMARC: an existing policy is kept;
//   - ownership, DKIM, MX, CNAME: created, or updated when a record of that type has another value;
//   - nothing is ever deleted, and a name already taken by a CNAME is skipped.
//
// With dryRun nothing is written; the result says what would change.
func PushRecords(ctx context.Context, p Provider, providerName, domainName string, records []Record, platformHost string, dryRun bool) (*PushResult, error) {
	zoneID, zoneName, err := p.FindZone(ctx, domainName)
	if err != nil {
		return nil, err
	}
	res := &PushResult{Provider: providerName, ZoneID: zoneID, ZoneName: zoneName, DryRun: dryRun}
	spfHost := SPFHost(platformHost)

	for _, rec := range records {
		ch := PushChange{Record: rec}
		existing, err := p.ListRecords(ctx, zoneID, rec.Name)
		if err != nil {
			ch.Action, ch.Message = "error", err.Error()
			res.Changes = append(res.Changes, ch)
			res.Errors++
			continue
		}
		var sameType, cnames []ProviderRecord
		for _, e := range existing {
			switch {
			case strings.EqualFold(e.Type, rec.Type):
				sameType = append(sameType, e)
			case strings.EqualFold(e.Type, "CNAME"):
				cnames = append(cnames, e)
			}
		}

		want := ProviderRecord{Type: rec.Type, Name: rec.Name, Content: rec.Value, Priority: rec.Priority, TTL: rec.TTL}
		var update *ProviderRecord

		switch {
		case len(cnames) > 0:
			ch.Action = "skipped"
			ch.Previous = "CNAME " + cnames[0].Content
			ch.Message = "a CNAME already exists at this name"
			if rec.Purpose == PurposeBounceMX || rec.Purpose == PurposeBounceSPF {
				ch.Message += " (an older bounce setup; it keeps working)"
			}
		case rec.Purpose == PurposeSPF || rec.Purpose == PurposeBounceSPF:
			var spfs []ProviderRecord
			for _, e := range sameType {
				if strings.HasPrefix(strings.ToLower(unquote(e.Content)), "v=spf1") {
					spfs = append(spfs, e)
				}
			}
			switch {
			case len(spfs) > 1:
				ch.Action, ch.Message = "skipped", "the name has more than one SPF record; merge them by hand first"
			case len(spfs) == 1 && spfIncludes(unquote(spfs[0].Content), spfHost):
				ch.Action, ch.Previous = "unchanged", unquote(spfs[0].Content)
			case len(spfs) == 1:
				e := spfs[0]
				ch.Previous = unquote(e.Content)
				e.Content = MergeSPF(ch.Previous, spfHost)
				ch.Record.Value = e.Content
				update, ch.Action = &e, "update"
			default:
				ch.Action = "create"
			}
		case rec.Purpose == PurposeDMARC:
			ch.Action = "create"
			for _, e := range sameType {
				if strings.HasPrefix(unquote(e.Content), "v=DMARC1") {
					ch.Action, ch.Previous, ch.Message = "unchanged", unquote(e.Content), "existing DMARC policy kept"
				}
			}
		case rec.Purpose == PurposeBounceMX:
			ch.Action = "create"
			for _, e := range sameType {
				if normHost(e.Content) == normHost(rec.Value) {
					ch.Action = "unchanged"
				}
			}
		default: // ownership, DKIM, tracking CNAME: one record of that type at the name
			ch.Action = "create"
			if len(sameType) > 0 {
				e := sameType[0]
				ch.Previous = unquote(e.Content)
				if compact(ch.Previous) == compact(rec.Value) || (rec.Type == "CNAME" && normHost(ch.Previous) == normHost(rec.Value)) {
					ch.Action = "unchanged"
				} else {
					e.Content, e.Priority, e.TTL = rec.Value, rec.Priority, rec.TTL
					update, ch.Action = &e, "update"
				}
			}
		}

		if !dryRun {
			var werr error
			switch ch.Action {
			case "create":
				werr = p.CreateRecord(ctx, zoneID, want)
			case "update":
				werr = p.UpdateRecord(ctx, zoneID, *update)
			}
			if werr != nil {
				ch.Action, ch.Message = "error", werr.Error()
				res.Errors++
			}
		}
		res.Changes = append(res.Changes, ch)
	}
	return res, nil
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, `"`) {
		return normalizeValue("TXT", s)
	}
	return s
}

// CloudflareAPIBase is Cloudflare's v4 API; tests point a client at a local server instead.
const CloudflareAPIBase = "https://api.cloudflare.com/client/v4"

// Cloudflare publishes records with a Cloudflare API token that has Zone:Read and DNS:Edit on
// the zone. The token is used for the one request and never stored.
type Cloudflare struct {
	Token   string
	BaseURL string
	Client  *http.Client
}

func NewCloudflare(token string) *Cloudflare {
	return &Cloudflare{Token: strings.TrimSpace(token), BaseURL: CloudflareAPIBase, Client: &http.Client{Timeout: 20 * time.Second}}
}

type cfError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (c *Cloudflare) do(ctx context.Context, method, path string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.BaseURL, "/")+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Client.Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var env struct {
		Success bool            `json:"success"`
		Errors  []cfError       `json:"errors"`
		Result  json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("cloudflare: unexpected response (HTTP %d)", resp.StatusCode)
	}
	if !env.Success {
		var msgs []string
		for _, e := range env.Errors {
			msgs = append(msgs, fmt.Sprintf("%s (code %d)", e.Message, e.Code))
		}
		if len(msgs) == 0 {
			msgs = append(msgs, fmt.Sprintf("HTTP %d", resp.StatusCode))
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return fmt.Errorf("cloudflare refused the token: %s", strings.Join(msgs, "; "))
		}
		return fmt.Errorf("cloudflare: %s", strings.Join(msgs, "; "))
	}
	if out != nil {
		return json.Unmarshal(env.Result, out)
	}
	return nil
}

// FindZone tries domainName and each parent (mail.example.co.uk, example.co.uk, co.uk) until
// the token can see a zone by that name.
func (c *Cloudflare) FindZone(ctx context.Context, domainName string) (string, string, error) {
	if c.Token == "" {
		return "", "", errors.New("a Cloudflare API token is required")
	}
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(domainName), "."), ".")
	for i := 0; i < len(labels)-1; i++ {
		candidate := strings.Join(labels[i:], ".")
		var zones []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := c.do(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(candidate), nil, &zones); err != nil {
			return "", "", err
		}
		if len(zones) > 0 {
			return zones[0].ID, zones[0].Name, nil
		}
	}
	return "", "", fmt.Errorf("no Cloudflare zone for %s is visible to this token (it needs Zone:Read and DNS:Edit on the zone)", domainName)
}

func (c *Cloudflare) ListRecords(ctx context.Context, zoneID, name string) ([]ProviderRecord, error) {
	var out []ProviderRecord
	path := fmt.Sprintf("/zones/%s/dns_records?per_page=100&name=%s", url.PathEscape(zoneID), url.QueryEscape(strings.TrimSuffix(name, ".")))
	if err := c.do(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

type cfRecordBody struct {
	Type     string `json:"type"`
	Name     string `json:"name"`
	Content  string `json:"content"`
	TTL      int    `json:"ttl"`
	Priority *int   `json:"priority,omitempty"`
	Proxied  *bool  `json:"proxied,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

func cfBody(r ProviderRecord) cfRecordBody {
	b := cfRecordBody{Type: strings.ToUpper(r.Type), Name: strings.TrimSuffix(r.Name, "."), Content: r.Content, TTL: r.TTL, Comment: "Added by Mailvex"}
	if b.TTL <= 0 {
		b.TTL = 1 // automatic
	}
	if b.Type == "MX" {
		p := r.Priority
		b.Priority = &p
	}
	if b.Type == "CNAME" {
		off := false // mail and tracking hosts must resolve to the origin, not Cloudflare's proxy
		b.Proxied = &off
	}
	return b
}

func (c *Cloudflare) CreateRecord(ctx context.Context, zoneID string, r ProviderRecord) error {
	return c.do(ctx, http.MethodPost, fmt.Sprintf("/zones/%s/dns_records", url.PathEscape(zoneID)), cfBody(r), nil)
}

func (c *Cloudflare) UpdateRecord(ctx context.Context, zoneID string, r ProviderRecord) error {
	if r.ID == "" {
		return errors.New("cloudflare: record has no ID")
	}
	return c.do(ctx, http.MethodPut, fmt.Sprintf("/zones/%s/dns_records/%s", url.PathEscape(zoneID), url.PathEscape(r.ID)), cfBody(r), nil)
}

// SupportedProviders lists the DNS providers PushRecords can publish to.
var SupportedProviders = []map[string]string{
	{"id": "cloudflare", "name": "Cloudflare", "credentials": "API token with Zone:Read and DNS:Edit for the zone", "token_url": "https://dash.cloudflare.com/profile/api-tokens"},
	{"id": "digitalocean", "name": "DigitalOcean", "credentials": "Personal access token with read and write access to Domains", "token_url": "https://cloud.digitalocean.com/account/api/tokens"},
}

// NewProvider builds a provider by id from the credentials the caller supplied.
func NewProvider(id, token string) (Provider, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	if id != "" && id != "cloudflare" && id != "digitalocean" {
		return nil, fmt.Errorf("unsupported DNS provider %q (supported: cloudflare, digitalocean)", id)
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("api_token is required")
	}
	if id == "digitalocean" {
		return NewDigitalOcean(token), nil
	}
	return NewCloudflare(token), nil
}
