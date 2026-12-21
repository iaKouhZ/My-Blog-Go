package app

import (
	"regexp"
	"strings"
	"testing"
)

func TestLockNamesFitStoreLockPattern(t *testing.T) {
	lockPattern := regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	longTarget := strings.Repeat("user@example.com", 8)
	names := map[string]string{
		"throttle": throttleLockName(throttleKey("login_" + keyDigestHex("203.0.113.1"))),
		"vsend":    (&reqState{}).verifyTargetLock("email", longTarget),
		"qqbind":   "qqbind-" + md5Hex(strings.Repeat("openid-", 32)),
	}
	for label, name := range names {
		if len(name) > 64 || !lockPattern.MatchString(name) {
			t.Errorf("%s lock name %q (len=%d) must match %s", label, name, len(name), lockPattern)
		}
	}
	digest := md5Hex("some-openid")
	if !regexp.MustCompile(`^[0-9a-f]{48}$`).MatchString(digest) {
		t.Errorf("md5Hex compat digest %q must be 48 hex chars", digest)
	}
	if !lockPattern.MatchString(digest) {
		t.Errorf("md5Hex compat digest %q must satisfy lock pattern", digest)
	}
	if got := len(keyDigestHex("sample")); got != 64 {
		t.Errorf("keyDigestHex length = %d, want 64 for data_key", got)
	}
}
