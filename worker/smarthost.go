package worker

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/senthilnasa/mailvex/core/domain"
)

// SmartHostFromEnv reads the platform relay from MVX_RELAY_* variables. It returns nil when
// MVX_RELAY_HOST is empty, so mail goes straight to recipients' MX hosts.
//
//	MVX_RELAY_HOST      relay host name, e.g. smtp-relay.gmail.com
//	MVX_RELAY_PORT      default 587, or 465 with MVX_RELAY_TLS=tls
//	MVX_RELAY_TLS       starttls (default, required), tls (implicit, port 465) or none (trusted LAN only)
//	MVX_RELAY_USERNAME  optional; leave empty for a relay that admits this server by IP address
//	MVX_RELAY_PASSWORD  required with a username
func SmartHostFromEnv(getenv func(string) string) (*domain.Relay, string, error) {
	host := strings.TrimSpace(getenv("MVX_RELAY_HOST"))
	if host == "" {
		return nil, "", nil
	}
	if strings.ContainsAny(host, ":/ ") {
		return nil, "", fmt.Errorf("MVX_RELAY_HOST must be a bare host name, got %q", host)
	}

	tlsMode := strings.ToLower(strings.TrimSpace(getenv("MVX_RELAY_TLS")))
	switch tlsMode {
	case "":
		tlsMode = "starttls"
	case "starttls", "tls", "none":
	default:
		return nil, "", fmt.Errorf("MVX_RELAY_TLS must be starttls, tls or none, got %q", tlsMode)
	}

	port := 587
	if tlsMode == "tls" {
		port = 465
	}
	if p := strings.TrimSpace(getenv("MVX_RELAY_PORT")); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, "", fmt.Errorf("MVX_RELAY_PORT must be a port number, got %q", p)
		}
		port = n
	}

	user := strings.TrimSpace(getenv("MVX_RELAY_USERNAME"))
	pass := getenv("MVX_RELAY_PASSWORD")
	if user != "" && pass == "" {
		return nil, "", fmt.Errorf("MVX_RELAY_USERNAME is set but MVX_RELAY_PASSWORD is empty")
	}
	if user != "" && tlsMode == "none" && !isLoopbackHost(host) {
		return nil, "", fmt.Errorf("refusing to send the relay password to %s without TLS: set MVX_RELAY_TLS=starttls or tls", host)
	}

	relay := &domain.Relay{
		ID:                "relay_env",
		Name:              "MVX_RELAY_HOST",
		Host:              host,
		Port:              port,
		TLSMode:           tlsMode,
		FromRewritePolicy: "preserve",
		IsActive:          true,
		CreatedAt:         time.Now().UTC(),
	}
	if user != "" {
		relay.AuthUser = &user
	}
	return relay, pass, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
