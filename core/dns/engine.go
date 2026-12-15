package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/senthilnasa/mailvex/core/domain"
)

// Resolver abstracts DNS lookups across multi-resolvers or test stubs
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupCNAME(ctx context.Context, name string) (string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
}

// SystemResolver uses Go standard net.Resolver
type SystemResolver struct {
	resolver *net.Resolver
}

func NewSystemResolver() *SystemResolver {
	return &SystemResolver{
		resolver: net.DefaultResolver,
	}
}

func (s *SystemResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return s.resolver.LookupTXT(ctx, name)
}

func (s *SystemResolver) LookupCNAME(ctx context.Context, name string) (string, error) {
	return s.resolver.LookupCNAME(ctx, name)
}

func (s *SystemResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return s.resolver.LookupMX(ctx, name)
}

// StubResolver enables deterministic DNS testing without external network dependencies
type StubResolver struct {
	TXTRecords   map[string][]string
	CNAMERecords map[string]string
	MXRecords    map[string][]*net.MX
}

func NewStubResolver() *StubResolver {
	return &StubResolver{
		TXTRecords:   make(map[string][]string),
		CNAMERecords: make(map[string]string),
		MXRecords:    make(map[string][]*net.MX),
	}
}

func (s *StubResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	normalized := strings.TrimSuffix(strings.ToLower(name), ".")
	if val, ok := s.TXTRecords[normalized]; ok {
		return val, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name}
}

func (s *StubResolver) LookupCNAME(ctx context.Context, name string) (string, error) {
	normalized := strings.TrimSuffix(strings.ToLower(name), ".")
	if val, ok := s.CNAMERecords[normalized]; ok {
		return val, nil
	}
	return "", &net.DNSError{Err: "no such host", Name: name}
}

func (s *StubResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	normalized := strings.TrimSuffix(strings.ToLower(name), ".")
	if val, ok := s.MXRecords[normalized]; ok {
		return val, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name}
}

// Engine coordinates DNS checks and updates domain records
type Engine struct {
	resolver Resolver
}

func NewEngine(res Resolver) *Engine {
	if res == nil {
		res = NewSystemResolver()
	}
	return &Engine{resolver: res}
}

type CheckResult struct {
	RecordType    string
	Name          string
	ExpectedValue string
	Priority      int
	ObservedValue string
	Status        string // pass, warning, fail
	ErrorMessage  string
}

func isLocalDomain(dom *domain.Domain) bool {
	n := strings.ToLower(dom.Name)
	return dom.Type == "local" || strings.HasSuffix(n, ".local") || strings.HasSuffix(n, ".lan") ||
		strings.HasSuffix(n, ".internal") || strings.HasSuffix(n, ".test")
}

func normHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

// VerifyDomain checks each record of RequiredRecords against DNS. It reports whether every
// required record (ownership, DKIM) passed; the others only warn when missing.
func (e *Engine) VerifyDomain(ctx context.Context, dom *domain.Domain, dkim *domain.DKIMKey, platformHost string) ([]CheckResult, bool) {
	if e == nil {
		e = NewEngine(NewSystemResolver())
	}
	if e.resolver == nil {
		e.resolver = NewSystemResolver()
	}
	if dom == nil {
		return nil, false
	}

	expected := RequiredRecords(dom, dkim, platformHost)

	// Local domains (homelab, test, internal LAN) have no public DNS to check.
	if isLocalDomain(dom) {
		results := make([]CheckResult, 0, len(expected))
		for _, rec := range expected {
			results = append(results, CheckResult{
				RecordType: rec.Type, Name: rec.Name, ExpectedValue: rec.Value, Priority: rec.Priority,
				ObservedValue: "local-domain-bypass", Status: "pass",
			})
		}
		return results, true
	}

	allPassed := true
	results := make([]CheckResult, 0, len(expected))
	for _, rec := range expected {
		res := CheckResult{RecordType: rec.Type, Name: rec.Name, ExpectedValue: rec.Value, Priority: rec.Priority}
		switch rec.Purpose {
		case PurposeOwnership:
			e.checkTXT(ctx, &res, func(t string) bool { return strings.TrimSpace(t) == rec.Value }, "fail",
				fmt.Sprintf("No TXT record found at %s", rec.Name), fmt.Sprintf("Expected '%s'", rec.Value))
		case PurposeDKIM:
			if dkim == nil || dkim.PublicKey == "" {
				res.Status, res.ErrorMessage = "fail", "No active DKIM key found for domain"
				break
			}
			e.checkTXT(ctx, &res, func(t string) bool { return strings.Contains(strings.ReplaceAll(t, " ", ""), dkim.PublicKey) }, "fail",
				fmt.Sprintf("No DKIM record found at %s", rec.Name), "DKIM public key does not match")
		case PurposeSPF, PurposeBounceSPF:
			include := SPFHost(platformHost)
			e.checkTXT(ctx, &res, func(t string) bool { return strings.HasPrefix(t, "v=spf1") && spfIncludes(t, include) }, "warning",
				"No SPF record found (recommended for deliverability)",
				fmt.Sprintf("SPF record does not include %s; mail may fail SPF unless it lists the sending IPs directly", include))
		case PurposeDMARC:
			e.checkTXT(ctx, &res, func(t string) bool { return strings.HasPrefix(t, "v=DMARC1") }, "warning",
				"No DMARC record found", "No record starting with v=DMARC1 found")
		case PurposeBounceMX:
			e.checkBounceMX(ctx, &res, platformHost)
		case PurposeTracking:
			e.checkCNAME(ctx, &res)
		}
		if rec.Required && res.Status != "pass" {
			allPassed = false
		}
		results = append(results, res)
	}
	return results, allPassed
}

// checkTXT looks up res.Name and passes when one TXT string satisfies ok. With no record at all
// it reports missingMsg; with records but none matching, mismatchMsg. Both at level failStatus.
func (e *Engine) checkTXT(ctx context.Context, res *CheckResult, ok func(string) bool, failStatus, missingMsg, mismatchMsg string) {
	txts, err := e.resolver.LookupTXT(ctx, res.Name)
	if err != nil || len(txts) == 0 {
		res.Status, res.ErrorMessage = failStatus, missingMsg
		return
	}
	res.ObservedValue = strings.Join(txts, ", ")
	for _, t := range txts {
		if ok(t) {
			res.ObservedValue = t
			res.Status = "pass"
			return
		}
	}
	res.Status, res.ErrorMessage = failStatus, mismatchMsg
}

func (e *Engine) checkCNAME(ctx context.Context, res *CheckResult) {
	cname, err := e.resolver.LookupCNAME(ctx, res.Name)
	if err != nil || normHost(cname) == "" || normHost(cname) == normHost(res.Name) {
		res.Status, res.ErrorMessage = "warning", fmt.Sprintf("No CNAME record found at %s", res.Name)
		return
	}
	res.ObservedValue = normHost(cname)
	if res.ObservedValue == normHost(res.ExpectedValue) {
		res.Status = "pass"
		return
	}
	res.Status, res.ErrorMessage = "warning", fmt.Sprintf("Expected CNAME '%s', got '%s'", res.ExpectedValue, res.ObservedValue)
}

// checkBounceMX passes when bounce.<domain> has an MX pointing at the platform host, or (the
// older setup) is a CNAME to bounce.<platform host>, which carries its own MX and SPF.
func (e *Engine) checkBounceMX(ctx context.Context, res *CheckResult, platformHost string) {
	if mxs, err := e.resolver.LookupMX(ctx, res.Name); err == nil && len(mxs) > 0 {
		var hosts []string
		for _, mx := range mxs {
			hosts = append(hosts, normHost(mx.Host))
			if normHost(mx.Host) == normHost(platformHost) {
				res.ObservedValue = normHost(mx.Host)
				res.Status = "pass"
				return
			}
		}
		res.ObservedValue = strings.Join(hosts, ", ")
	}
	if cname, err := e.resolver.LookupCNAME(ctx, res.Name); err == nil && normHost(cname) == normHost(BounceHost(platformHost)) {
		res.ObservedValue = "CNAME " + normHost(cname)
		res.Status = "pass"
		return
	}
	res.Status = "warning"
	if res.ObservedValue != "" {
		res.ErrorMessage = fmt.Sprintf("MX of %s is %s, not %s: bounces will not reach Mailvex", res.Name, res.ObservedValue, platformHost)
	} else {
		res.ErrorMessage = fmt.Sprintf("No MX record at %s: bounces will not reach Mailvex and the domain's own address is used as Return-Path", res.Name)
	}
}

// CheckDegradedStatus assesses if a previously verified domain should transition to degraded or suspended
func CheckDegradedStatus(dom *domain.Domain, ownershipPassed bool, gracePeriodHours int) (newStatus string, changed bool) {
	now := time.Now().UTC()

	// If ownership passes and domain was degraded, recover to verified
	if ownershipPassed {
		if dom.Status == "degraded" {
			dom.Status = "verified"
			dom.DegradedAt = nil
			return "verified", true
		}
		return dom.Status, false
	}

	// Ownership failed:
	if dom.Status == "verified" {
		dom.Status = "degraded"
		dom.DegradedAt = &now
		return "degraded", true
	} else if dom.Status == "degraded" && dom.DegradedAt != nil {
		cutoff := dom.DegradedAt.Add(time.Duration(gracePeriodHours) * time.Hour)
		if now.After(cutoff) {
			dom.Status = "suspended"
			return "suspended", true
		}
	}

	return dom.Status, false
}
