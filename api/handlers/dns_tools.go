package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/senthilnasa/mailvex/api/middleware"
	"github.com/senthilnasa/mailvex/core/dns"
	"github.com/senthilnasa/mailvex/core/domain"
)

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

// domainForRequest loads the {id} domain of the caller's tenant.
func (a *API) domainForRequest(w http.ResponseWriter, r *http.Request) (*domain.Domain, bool) {
	tenantID, _ := r.Context().Value(middleware.TenantIDKey).(string)
	dom, err := a.repo.GetDomain(r.Context(), tenantID, r.PathValue("id"))
	if err != nil || dom == nil {
		writeJSONError(w, http.StatusNotFound, "not_found", "Domain not found")
		return nil, false
	}
	return dom, true
}

func (a *API) auditDomain(ctx context.Context, dom *domain.Domain, action, after string) {
	if a.audit == nil {
		return
	}
	user, _ := ctx.Value(middleware.UserKey).(*domain.User)
	var actor *string
	if user != nil {
		actor = &user.ID
	}
	tenantID := dom.TenantID
	_ = a.audit.Log(ctx, &domain.AuditLog{
		TenantID: &tenantID, ActorUserID: actor, Action: action,
		ResourceType: "domain", ResourceID: dom.ID, AfterState: after,
	})
}

// requiredRecordsFor returns the records the domain needs now.
func (a *API) requiredRecordsFor(ctx context.Context, dom *domain.Domain) []dns.Record {
	dkim, _ := a.repo.GetActiveDKIMKey(ctx, dom.ID)
	if dkim == nil {
		// A domain whose key is not yet active still needs its pending key published.
		dkim = a.latestDKIMKey(ctx, dom)
	}
	recs := dns.RequiredRecords(dom, dkim, a.GetPlatformHost())
	for i := range recs {
		if strings.EqualFold(recs[i].Type, "MX") && recs[i].Priority == 0 {
			recs[i].Priority = 10
		}
	}
	return recs
}

func (a *API) latestDKIMKey(ctx context.Context, dom *domain.Domain) *domain.DKIMKey {
	records, _ := a.repo.GetDNSRecords(ctx, dom.ID)
	for _, r := range records {
		if dns.PurposeOf(r.RecordType, r.Name, dom.Name) == dns.PurposeDKIM {
			sel := strings.SplitN(r.Name, ".", 2)[0]
			return &domain.DKIMKey{Selector: sel, PublicKey: strings.TrimPrefix(r.ExpectedValue, "v=DKIM1; k=rsa; p=")}
		}
	}
	return nil
}

// UpdateDomainRequest changes a domain's settings. Omitted fields keep their value.
type UpdateDomainRequest struct {
	TrackOpens  *bool `json:"track_opens"`
	TrackClicks *bool `json:"track_clicks"`
}

// UpdateDomainHandler sets a domain's open/click tracking defaults (PATCH /v1/domains/{id}).
func (a *API) UpdateDomainHandler(w http.ResponseWriter, r *http.Request) {
	dom, ok := a.domainForRequest(w, r)
	if !ok {
		return
	}
	var req UpdateDomainRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "Malformed JSON")
		return
	}
	if req.TrackOpens != nil {
		dom.TrackOpens = *req.TrackOpens
	}
	if req.TrackClicks != nil {
		dom.TrackClicks = *req.TrackClicks
	}
	dom.UpdatedAt = time.Now().UTC()
	if err := a.repo.UpdateDomain(r.Context(), dom); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "update_failed", err.Error())
		return
	}
	a.auditDomain(r.Context(), dom, "domain.updated", fmt.Sprintf(`{"track_opens":%t,"track_clicks":%t}`, dom.TrackOpens, dom.TrackClicks))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"domain": dom})
}

// DeleteDomainHandler removes a domain with its DKIM keys and DNS records (DELETE /v1/domains/{id}).
func (a *API) DeleteDomainHandler(w http.ResponseWriter, r *http.Request) {
	dom, ok := a.domainForRequest(w, r)
	if !ok {
		return
	}
	if err := a.repo.DeleteDomain(r.Context(), dom.TenantID, dom.ID); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "delete_failed", err.Error())
		return
	}
	a.auditDomain(r.Context(), dom, "domain.deleted", `{"name":"`+dom.Name+`"}`)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"id": dom.ID, "deleted": true})
}

// ExportDNSRecordsHandler downloads the records a domain needs
// (GET /v1/domains/{id}/dns/export?format=bind|csv|json).
func (a *API) ExportDNSRecordsHandler(w http.ResponseWriter, r *http.Request) {
	dom, ok := a.domainForRequest(w, r)
	if !ok {
		return
	}
	records := a.requiredRecordsFor(r.Context(), dom)

	// Last check result of each record, when there is one.
	status := map[string]string{}
	if stored, err := a.repo.GetDNSRecords(r.Context(), dom.ID); err == nil {
		for _, s := range stored {
			status[dns.RecordKey(s.RecordType, s.Name, s.ExpectedValue)] = s.Status
		}
	}

	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "" {
		format = dns.FormatBIND
	}
	base := strings.ReplaceAll(dom.Name, ".", "_") + "_mailvex"
	now := time.Now().UTC()
	switch format {
	case dns.FormatBIND, "zone", "txt":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.zone.txt"`)
		_, _ = w.Write(dns.ExportBIND(dom.Name, records, now))
	case dns.FormatCSV:
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.csv"`)
		_, _ = w.Write(dns.ExportCSV(records, status))
	case dns.FormatJSON:
		type out struct {
			dns.Record
			Status string `json:"status,omitempty"`
		}
		list := make([]out, 0, len(records))
		for _, rec := range records {
			list = append(list, out{Record: rec, Status: status[dns.RecordKey(rec.Type, rec.Name, rec.Value)]})
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.json"`)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"domain": dom.Name, "platform_host": a.GetPlatformHost(), "generated_at": now, "records": list,
		})
	default:
		writeJSONError(w, http.StatusBadRequest, "invalid_format", "format must be bind, csv or json")
	}
}

// ImportDNSRecordsHandler checks an exported zone (BIND, CSV or JSON, from any DNS provider)
// against the records the domain needs, before or instead of waiting for DNS to propagate
// (POST /v1/domains/{id}/dns/import). Body: the file itself, or JSON {"content": "...", "format": "bind"}.
func (a *API) ImportDNSRecordsHandler(w http.ResponseWriter, r *http.Request) {
	dom, ok := a.domainForRequest(w, r)
	if !ok {
		return
	}
	data, err := dns.ReadAllLimited(r.Body, 2<<20)
	if err != nil {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "too_large", err.Error())
		return
	}
	format := r.URL.Query().Get("format")
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var wrap struct {
			Content string `json:"content"`
			Format  string `json:"format"`
		}
		if json.Unmarshal(data, &wrap) == nil && wrap.Content != "" {
			data = []byte(wrap.Content)
			if wrap.Format != "" {
				format = wrap.Format
			}
		}
	}
	zone, err := dns.ParseZone(data, format, dom.Name)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_zone", err.Error())
		return
	}
	checks := dns.CompareZone(a.requiredRecordsFor(r.Context(), dom), zone, a.GetPlatformHost())
	summary := map[string]int{}
	ready := true
	for _, c := range checks {
		summary[c.Status]++
		if c.Required && c.Status != "present" {
			ready = false
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"domain":         dom.Name,
		"records_parsed": len(zone),
		"checks":         checks,
		"summary":        summary,
		// ready: the zone holds every record verification requires (ownership and DKIM).
		"ready": ready,
	})
}

// PushDNSRecordsRequest publishes a domain's records to a DNS provider.
type PushDNSRecordsRequest struct {
	Provider string `json:"provider"`  // "cloudflare"
	APIToken string `json:"api_token"` // used for this request only, never stored
	DryRun   bool   `json:"dry_run"`
	// Purposes limits the push to some records (ownership, spf, dkim, dmarc, bounce_mx,
	// bounce_spf, tracking); empty pushes all of them.
	Purposes []string `json:"purposes,omitempty"`
}

// DNSProviderFactory builds DNS providers; tests swap it for a fake.
var DNSProviderFactory = dns.NewProvider

// ListDNSProvidersHandler lists the providers records can be pushed to (GET /v1/dns/providers).
func (a *API) ListDNSProvidersHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": dns.SupportedProviders})
}

// PushDNSRecordsHandler creates or updates the domain's records at a DNS provider
// (POST /v1/domains/{id}/dns/push). Run verification afterwards to confirm the records resolve.
func (a *API) PushDNSRecordsHandler(w http.ResponseWriter, r *http.Request) {
	dom, ok := a.domainForRequest(w, r)
	if !ok {
		return
	}
	var req PushDNSRecordsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "Malformed JSON")
		return
	}
	if dom.Type == "local" {
		writeJSONError(w, http.StatusBadRequest, "local_domain", "Local domains have no public DNS to publish to")
		return
	}
	provider, err := DNSProviderFactory(req.Provider, req.APIToken)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_provider", err.Error())
		return
	}
	records := a.requiredRecordsFor(r.Context(), dom)
	if len(req.Purposes) > 0 {
		keep := map[string]bool{}
		for _, p := range req.Purposes {
			keep[strings.ToLower(p)] = true
		}
		var filtered []dns.Record
		for _, rec := range records {
			if keep[rec.Purpose] {
				filtered = append(filtered, rec)
			}
		}
		records = filtered
	}

	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	providerName := strings.ToLower(req.Provider)
	if providerName == "" {
		providerName = "cloudflare"
	}
	result, err := dns.PushRecords(ctx, provider, providerName, dom.Name, records, a.GetPlatformHost(), req.DryRun)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "provider_error", err.Error())
		return
	}
	if !req.DryRun {
		changed := 0
		for _, c := range result.Changes {
			if c.Action == "create" || c.Action == "update" {
				changed++
			}
		}
		a.auditDomain(r.Context(), dom, "domain.dns.pushed", fmt.Sprintf(`{"provider":%q,"zone":%q,"changed":%d,"errors":%d}`, providerName, result.ZoneName, changed, result.Errors))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

// ListDMARCReportsHandler returns the DMARC aggregate reports received for a domain, with totals
// (GET /v1/domains/{id}/dmarc-reports?limit=).
func (a *API) ListDMARCReportsHandler(w http.ResponseWriter, r *http.Request) {
	dom, ok := a.domainForRequest(w, r)
	if !ok {
		return
	}
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	reports, err := a.repo.ListDMARCReports(r.Context(), dom.TenantID, dom.ID, limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", "Could not load reports")
		return
	}
	if reports == nil {
		reports = []*domain.DMARCReport{}
	}
	type sourceTotal struct {
		SourceIP string `json:"source_ip"`
		Messages int    `json:"messages"`
		Passed   int    `json:"passed"`
		Failed   int    `json:"failed"`
	}
	totals := map[string]int{"reports": len(reports)}
	bySource := map[string]*sourceTotal{}
	for _, rep := range reports {
		totals["messages"] += rep.Messages
		totals["passed"] += rep.Passed
		totals["failed"] += rep.Failed
		totals["quarantined"] += rep.Quarantine
		totals["rejected"] += rep.Rejected
		for _, row := range rep.Rows {
			st := bySource[row.SourceIP]
			if st == nil {
				st = &sourceTotal{SourceIP: row.SourceIP}
				bySource[row.SourceIP] = st
			}
			st.Messages += row.Count
			if row.DKIM == "pass" || row.SPF == "pass" {
				st.Passed += row.Count
			} else {
				st.Failed += row.Count
			}
		}
	}
	sources := make([]*sourceTotal, 0, len(bySource))
	for _, st := range bySource {
		sources = append(sources, st)
	}
	sort.Slice(sources, func(i, j int) bool { return sources[i].Messages > sources[j].Messages })
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"data":           reports,
		"totals":         totals,
		"sources":        sources,
		"report_address": dns.DMARCReportMailbox + "@" + a.GetPlatformHost(),
	})
}

// TLSAskHandler answers a TLS proxy's on-demand certificate check (Caddy's on_demand_tls ask):
// 200 only for track.<domain> of a hosted domain whose tracking CNAME verified, so certificates
// are issued for those names and no others (GET /internal/tls/ask?domain=).
func (a *API) TLSAskHandler(w http.ResponseWriter, r *http.Request) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.URL.Query().Get("domain")), "."))
	if strings.HasPrefix(host, "track.") && TrackingHostReady(r.Context(), a.repo, strings.TrimPrefix(host, "track.")) {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

// TrackingHostReady reports whether track.<domainName> was verified to point at Mailvex.
func TrackingHostReady(ctx context.Context, repo interface {
	GetDomainByName(context.Context, string) (*domain.Domain, error)
	GetDNSRecords(context.Context, string) ([]*domain.DNSRecord, error)
}, domainName string) bool {
	dom, err := repo.GetDomainByName(ctx, domainName)
	if err != nil || dom == nil || dom.Status == "suspended" {
		return false
	}
	records, err := repo.GetDNSRecords(ctx, dom.ID)
	return err == nil && dns.TrackingHostVerified(records, dom.Name)
}
