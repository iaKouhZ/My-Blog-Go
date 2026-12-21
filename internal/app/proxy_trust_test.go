package app

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// trusted_proxy_cidrs 的校验：逗号/空白/换行分隔，裸 IP 与 CIDR 均规范化为网络字符串，去重。
func TestParseTrustedProxyCIDRs(t *testing.T) {
	valid := []struct {
		raw  string
		want []string
	}{
		{"127.0.0.1/32, ::1/128", []string{"127.0.0.1/32", "::1/128"}},
		{"10.0.0.5\n192.168.1.1/24\t172.16.3.4", []string{"10.0.0.5/32", "192.168.1.0/24", "172.16.3.4/32"}},
		{" 127.0.0.1/32,,127.0.0.1/32 \r\n", []string{"127.0.0.1/32"}},
		{"", []string{}},
		{" , \n\t", []string{}},
		{"::1", []string{"::1/128"}},
	}
	for _, tc := range valid {
		got, ok := parseTrustedProxyCIDRs(tc.raw)
		if !ok {
			t.Errorf("parse %q rejected, want valid", tc.raw)
			continue
		}
		if len(got) != len(tc.want) {
			t.Errorf("parse %q = %v want %v", tc.raw, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("parse %q = %v want %v", tc.raw, got, tc.want)
				break
			}
		}
	}
	invalid := []string{
		"not-an-ip",
		"10.0.0.0/8, not-an-ip",
		"256.0.0.1",
		"10.0.0.0/33",
		"10.0.0.0/255.0.0.0",
		"fe80::1%eth0",
		"127.0.0.1/32/32",
		"http://127.0.0.1/32",
	}
	for _, raw := range invalid {
		if got, ok := parseTrustedProxyCIDRs(raw); ok {
			t.Errorf("parse %q accepted as %v, want rejection", raw, got)
		}
	}
}

// 存储值损坏或包含非法项时 fail-close，不信任任何转发头。
func TestTrustedProxyContainsFailClosed(t *testing.T) {
	ip := net.ParseIP("10.0.0.5")
	if trustedProxyContains("10.0.0.0/8,garbage", ip) {
		t.Fatal("corrupted trusted proxy list must not trust any peer")
	}
	if !trustedProxyContains("10.0.0.0/8", ip) {
		t.Fatal("valid CIDR should match")
	}
	if trustedProxyContains("", ip) {
		t.Fatal("empty list must trust no peer")
	}
	if !trustedProxyContains("127.0.0.1/32,::1/128", net.ParseIP("127.0.0.1")) {
		t.Fatal("default loopback CIDR should match")
	}
}

// Cookie 设置调用点按当前请求 opts 计算 Secure，并保持原有 HttpOnly/SameSite/Path。
func TestSessionCookieSecureUsesRequestOpts(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set("X-Forwarded-Proto", "https")

	c := sessionCookieFor(req, map[string]string{"trusted_proxy_cidrs": "127.0.0.1/32"}, "sid")
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Name != sessionCookie {
		t.Fatalf("trusted proxy cookie flags invalid: %+v", c)
	}
	untrusted := sessionCookieFor(req, map[string]string{"trusted_proxy_cidrs": ""}, "sid")
	if untrusted.Secure {
		t.Fatal("empty trusted proxy list must not set Secure from X-Forwarded-Proto")
	}
	if !untrusted.HttpOnly || untrusted.SameSite != http.SameSiteLaxMode {
		t.Fatalf("untrusted cookie flags changed: %+v", untrusted)
	}

	rec := httptest.NewRecorder()
	clearSessionCookie(rec, req, map[string]string{"trusted_proxy_cidrs": "127.0.0.1/32"})
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].MaxAge != -1 || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatalf("clearSessionCookie flags invalid: %+v", cookies)
	}
	rec = httptest.NewRecorder()
	httpSetSessionCookie(rec, req, map[string]string{"trusted_proxy_cidrs": ""}, "newid")
	cookies = rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Value != "newid" || cookies[0].Secure {
		t.Fatalf("httpSetSessionCookie must honour opts: %+v", cookies)
	}
}

// 非活跃账号的原因判定顺序与状态语义保持原样；时间抹平至少真正执行了 bcrypt 开销。
func TestInactiveAccountReasonAndEqualizedWork(t *testing.T) {
	now := time.Now()
	future := now.Add(time.Minute)
	user := &User{Status: 0, IsBanned: true, IsDeleted: true, LockedUntil: &future}
	if got := inactiveAccountReason(user, now); got != "locked" {
		t.Fatalf("locked must win, got %q", got)
	}
	if got := inactiveAccountReason(&User{Status: 0, IsBanned: true}, now); got != "disabled" {
		t.Fatalf("disabled must precede banned, got %q", got)
	}
	if got := inactiveAccountReason(&User{Status: 1, IsBanned: true, IsDeleted: true}, now); got != "banned" {
		t.Fatalf("banned must precede deleted, got %q", got)
	}
	if got := inactiveAccountReason(&User{Status: 1, IsDeleted: true}, now); got != "deleted" {
		t.Fatalf("deleted expected, got %q", got)
	}
	if got := inactiveAccountReason(&User{Status: 1}, now); got != "" {
		t.Fatalf("active account must have no inactive reason, got %q", got)
	}

	for _, hash := range []string{dummyPasswordHash, "malformed-hash"} {
		start := time.Now()
		equalizePasswordCheck("Some!Passw0rd", hash)
		if elapsed := time.Since(start); elapsed < 5*time.Millisecond {
			t.Fatalf("equalizePasswordCheck(%q) elapsed %v, bcrypt work not performed", hash, elapsed)
		}
	}
}
