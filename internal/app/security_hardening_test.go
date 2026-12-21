package app

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// CSRF：表单字段缺失时接受请求头，字段存在时以字段为准，错误或超长值一律拒绝。
func TestCSRFHeaderFallback(t *testing.T) {
	token := "csrf-token-for-header-fallback-0123456789"
	s := &reqState{
		r:    httptest.NewRequest(http.MethodPost, "/x", strings.NewReader("")),
		sess: &Session{CSRF: token},
	}
	s.r.Header.Set("X-CSRF-Token", token)
	if !s.csrfValid() {
		t.Fatal("valid X-CSRF-Token header rejected when form field is absent")
	}
	s.r.Header.Set("X-CSRF-Token", token+"x")
	if s.csrfValid() {
		t.Fatal("wrong X-CSRF-Token header accepted")
	}
	s.r.Header.Set("X-CSRF-Token", strings.Repeat("a", 129))
	if s.csrfValid() {
		t.Fatal("overlong X-CSRF-Token header accepted")
	}

	form := url.Values{"_csrf": {"wrong"}}
	r := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("X-CSRF-Token", token)
	if err := r.ParseForm(); err != nil {
		t.Fatal(err)
	}
	s.r = r
	if s.csrfValid() {
		t.Fatal("non-empty form field must take precedence over the header")
	}
}

// isHTTPS：TLS 仍是首要信号；转发头只对命中 trusted_proxy_cidrs 的直连对端生效，且只取第一个逗号前的值。
func TestIsHTTPSForwardedProtoTrust(t *testing.T) {
	defaultOpts := map[string]string{"trusted_proxy_cidrs": defaultTrustedProxyCIDRs}
	cases := []struct {
		name   string
		opts   map[string]string
		remote string
		proto  string
		want   bool
	}{
		{"public direct https", defaultOpts, "203.0.113.7:4242", "https", false},
		{"public direct http", defaultOpts, "203.0.113.7:4242", "http", false},
		{"loopback default trust", defaultOpts, "127.0.0.1:4242", "https", true},
		{"ipv6 loopback default trust", defaultOpts, "[::1]:4242", "https", true},
		{"private direct no longer trusted by default", defaultOpts, "10.0.0.5:4242", "https", false},
		{"private 192 direct not trusted by default", defaultOpts, "192.168.1.10:4242", "https", false},
		{"private 172 direct not trusted by default", defaultOpts, "172.16.0.1:4242", "https", false},
		{"missing option falls back to loopback default", map[string]string{}, "127.0.0.1:4242", "https", true},
		{"missing option rejects private", map[string]string{}, "10.0.0.5:4242", "https", false},
		{"explicit cidr trusts matching peer", map[string]string{"trusted_proxy_cidrs": "10.0.0.0/8"}, "10.0.0.5:4242", "https", true},
		{"explicit cidr excludes loopback", map[string]string{"trusted_proxy_cidrs": "10.0.0.0/8"}, "127.0.0.1:4242", "https", false},
		{"bare ip configured", map[string]string{"trusted_proxy_cidrs": "10.0.0.5"}, "10.0.0.5:4242", "https", true},
		{"empty list trusts no header", map[string]string{"trusted_proxy_cidrs": ""}, "127.0.0.1:4242", "https", false},
		{"loopback proto http", defaultOpts, "127.0.0.1:4242", "http", false},
		{"loopback first proto wins", defaultOpts, "127.0.0.1:4242", "https, http", true},
		{"loopback proto case/space", defaultOpts, "127.0.0.1:4242", " HTTPS ", true},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = tc.remote
		if tc.proto != "" {
			r.Header.Set("X-Forwarded-Proto", tc.proto)
		}
		if got := isHTTPS(r, tc.opts); got != tc.want {
			t.Errorf("%s: remote %s proto %q => %v want %v", tc.name, tc.remote, tc.proto, got, tc.want)
		}
	}
	tlsReq := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	tlsReq.RemoteAddr = "203.0.113.7:4242"
	if !isHTTPS(tlsReq, map[string]string{"trusted_proxy_cidrs": ""}) {
		t.Fatal("r.TLS must remain the primary signal")
	}
}

// 管理员强制改密的 2000 年哨兵值必须在 pwd_expire_enabled=0 时依然置位 PwdExpired。
func TestSyncPasswordExpiryForceChangeSentinel(t *testing.T) {
	sentinel := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	recent := time.Now()
	s := &reqState{
		app:  &App{},
		opts: map[string]string{"pwd_expire_enabled": "0"},
		sess: &Session{},
	}
	s.syncPasswordExpiry(&User{PasswordChangedAt: &sentinel})
	if !s.sess.PwdExpired {
		t.Fatal("force-change sentinel must set PwdExpired even when expiry policy is disabled")
	}
	s.syncPasswordExpiry(&User{PasswordChangedAt: &recent})
	if s.sess.PwdExpired {
		t.Fatal("recent password change must not set PwdExpired when expiry policy is disabled")
	}
}
