package core

import (
	"net"
	"strings"
)

// DomainAllowed reports whether a sending domain is in a key's or credential's allowed list.
// An empty list allows every domain of the tenant. Matching is exact and case-insensitive.
func DomainAllowed(allowed []string, sendingDomain string) bool {
	if len(allowed) == 0 {
		return true
	}
	d := strings.ToLower(strings.TrimSpace(sendingDomain))
	for _, a := range allowed {
		if strings.ToLower(strings.TrimSpace(strings.TrimPrefix(a, "@"))) == d {
			return true
		}
	}
	return false
}

// IPAllowed reports whether a client IP is inside one of the allowed CIDR ranges (or equals an
// allowed single address). An empty list allows every address.
func IPAllowed(allowed []string, clientIP string) bool {
	if len(allowed) == 0 {
		return true
	}
	ip := net.ParseIP(strings.TrimSpace(clientIP))
	if ip == nil {
		return false
	}
	for _, entry := range allowed {
		entry = strings.TrimSpace(entry)
		if _, ipNet, err := net.ParseCIDR(entry); err == nil {
			if ipNet.Contains(ip) {
				return true
			}
			continue
		}
		if single := net.ParseIP(entry); single != nil && single.Equal(ip) {
			return true
		}
	}
	return false
}
