package tracking

import "testing"

// Links in mail sent before tracking tokens were derived from the master key must keep working.
func TestLegacyTrackingTokensStillVerify(t *testing.T) {
	old := NewTrackingEngine(legacyTrackingSecret, nil)
	current := NewTrackingEngine(nil, nil)
	tok := old.SignClickToken("t", "m", "r", "l")
	if _, _, _, link, err := current.VerifyClickToken(tok); err != nil || link != "l" {
		t.Fatalf("legacy click token rejected: %v", err)
	}
	if _, _, _, err := current.VerifyOpenToken(old.SignOpenToken("t", "m", "r")); err != nil {
		t.Fatalf("legacy open token rejected: %v", err)
	}
	if _, _, _, _, err := NewTrackingEngine([]byte("other"), nil).VerifyClickToken(current.SignClickToken("t", "m", "r", "l")); err == nil {
		t.Fatal("token verified under the wrong key")
	}
}
