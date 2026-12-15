package dns

import (
	"fmt"
	"strings"

	"github.com/senthilnasa/mailvex/core/domain"
)

// Record purposes, used to tell records apart when names repeat (bounce.<domain> has an MX and
// a TXT) and by DNS providers to decide how to merge with what a zone already holds.
const (
	PurposeOwnership = "ownership"
	PurposeSPF       = "spf"
	PurposeDKIM      = "dkim"
	PurposeDMARC     = "dmarc"
	PurposeBounceMX  = "bounce_mx"
	PurposeBounceSPF = "bounce_spf"
	PurposeTracking  = "tracking"
)

// Record is one DNS record a sending domain should publish.
type Record struct {
	Type     string `json:"type"`               // TXT, CNAME or MX
	Name     string `json:"name"`               // fully qualified, no trailing dot
	Value    string `json:"value"`              // TXT text, CNAME target or MX host
	Priority int    `json:"priority,omitempty"` // MX only
	TTL      int    `json:"ttl"`
	Purpose  string `json:"purpose"`
	// Required records must exist for the domain to verify and sign; the rest improve
	// deliverability (SPF, DMARC), route bounces back (bounce_*) or brand links (tracking).
	Required bool `json:"required"`
}

// DefaultTTL is the TTL of every record Mailvex asks for (one hour).
const DefaultTTL = 3600

// BounceHost is the Return-Path domain of a sending domain: bounces are addressed to it.
func BounceHost(domainName string) string { return "bounce." + domainName }

// RequiredRecords lists the DNS records a domain needs, in the order the console shows them.
func RequiredRecords(dom *domain.Domain, dkim *domain.DKIMKey, platformHost string) []Record {
	if dom == nil {
		return nil
	}
	selector, pub := "mvx", ""
	if dkim != nil {
		if dkim.Selector != "" {
			selector = dkim.Selector
		}
		pub = dkim.PublicKey
	}
	spf := ExpectedSPF(SPFHost(platformHost))
	return []Record{
		{Type: "TXT", Name: "_mailvex-verify." + dom.Name, Value: "mailvex-verify=" + dom.OwnershipToken, TTL: DefaultTTL, Purpose: PurposeOwnership, Required: true},
		{Type: "TXT", Name: dom.Name, Value: spf, TTL: DefaultTTL, Purpose: PurposeSPF},
		{Type: "TXT", Name: fmt.Sprintf("%s._domainkey.%s", selector, dom.Name), Value: "v=DKIM1; k=rsa; p=" + pub, TTL: DefaultTTL, Purpose: PurposeDKIM, Required: true},
		{Type: "TXT", Name: "_dmarc." + dom.Name, Value: ExpectedDMARC(platformHost), TTL: DefaultTTL, Purpose: PurposeDMARC},
		{Type: "MX", Name: BounceHost(dom.Name), Value: platformHost, Priority: 10, TTL: DefaultTTL, Purpose: PurposeBounceMX},
		{Type: "TXT", Name: BounceHost(dom.Name), Value: spf, TTL: DefaultTTL, Purpose: PurposeBounceSPF},
		{Type: "CNAME", Name: "track." + dom.Name, Value: "track." + platformHost, TTL: DefaultTTL, Purpose: PurposeTracking},
	}
}

// DMARCReportMailbox is the local part, at the platform host, that receives DMARC aggregate
// (rua) reports for every hosted domain.
const DMARCReportMailbox = "dmarc-reports"

// ExpectedDMARC is the starting DMARC policy Mailvex suggests: monitor only, with aggregate
// reports sent to Mailvex. Because the report address is on another domain, receivers first
// check that the platform agreed to take them (RFC 7489 §7.1): see ReportAuthorizationRecord.
func ExpectedDMARC(platformHost string) string {
	return fmt.Sprintf("v=DMARC1; p=none; rua=mailto:%s@%s", DMARCReportMailbox, platformHost)
}

// ReportAuthorizationRecord is the TXT record the operator publishes once, in the platform's own
// zone, to accept DMARC reports for any domain: *._report._dmarc.<platform host> "v=DMARC1".
func ReportAuthorizationRecord(platformHost string) Record {
	return Record{Type: "TXT", Name: "*._report._dmarc." + strings.TrimSuffix(platformHost, "."), Value: "v=DMARC1", TTL: DefaultTTL}
}

// PurposeOf names the purpose of a stored record (which has no purpose field) from its type and
// name, so exports and provider pushes of records saved by older versions still work.
func PurposeOf(recordType, name, domainName string) string {
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	d := strings.ToLower(domainName)
	t := strings.ToUpper(recordType)
	switch {
	case strings.HasPrefix(n, "_mailvex-verify."):
		return PurposeOwnership
	case strings.Contains(n, "._domainkey."):
		return PurposeDKIM
	case strings.HasPrefix(n, "_dmarc."):
		return PurposeDMARC
	case n == "bounce."+d && t == "MX":
		return PurposeBounceMX
	case n == "bounce."+d && t == "CNAME":
		return PurposeBounceMX // legacy: a CNAME to bounce.<platform> did both jobs
	case n == "bounce."+d:
		return PurposeBounceSPF
	case strings.HasPrefix(n, "track."):
		return PurposeTracking
	case n == d:
		return PurposeSPF
	}
	return ""
}

// TrackingHostVerified reports whether verification found track.<domainName> pointing at
// Mailvex, so open/click links can use the sender's own domain.
func TrackingHostVerified(records []*domain.DNSRecord, domainName string) bool {
	want := "track." + strings.ToLower(strings.TrimSuffix(domainName, "."))
	for _, rec := range records {
		if rec != nil && strings.EqualFold(rec.RecordType, "CNAME") && rec.Status == "pass" &&
			strings.ToLower(strings.TrimSuffix(rec.Name, ".")) == want {
			return true
		}
	}
	return false
}
