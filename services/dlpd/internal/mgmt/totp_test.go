package mgmt

import (
	"testing"
	"time"
)

func TestTOTPVerifyReplay(t *testing.T) {
	sec := newTOTPSecret()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	code := totpCode(sec, now)
	step, ok := verifyTOTP(sec, code, nil, now, 1)
	if !ok || step <= 0 {
		t.Fatalf("expected valid code")
	}
	_, ok = verifyTOTP(sec, code, &step, now, 1)
	if ok {
		t.Fatal("replay should fail")
	}
}
