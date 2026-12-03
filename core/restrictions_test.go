package core

import "testing"

func TestDomainAllowed(t *testing.T) {
	if !DomainAllowed(nil, "example.org") {
		t.Error("empty list should allow every domain")
	}
	if !DomainAllowed([]string{" Example.ORG "}, "example.org") || !DomainAllowed([]string{"@example.org"}, "example.org") {
		t.Error("listed domain refused")
	}
	if DomainAllowed([]string{"example.org"}, "evil.example.org") || DomainAllowed([]string{"example.org"}, "other.org") {
		t.Error("unlisted domain allowed")
	}
}

func TestIPAllowed(t *testing.T) {
	cases := []struct {
		list []string
		ip   string
		want bool
	}{
		{nil, "203.0.113.1", true},
		{[]string{"10.0.0.0/8"}, "10.4.5.6", true},
		{[]string{"10.0.0.0/8"}, "203.0.113.1", false},
		{[]string{"203.0.113.7"}, "203.0.113.7", true},
		{[]string{"2001:db8::/32"}, "2001:db8::1", true},
		{[]string{"10.0.0.0/8"}, "not-an-ip", false},
	}
	for _, c := range cases {
		if got := IPAllowed(c.list, c.ip); got != c.want {
			t.Errorf("IPAllowed(%v, %q) = %v, want %v", c.list, c.ip, got, c.want)
		}
	}
}
