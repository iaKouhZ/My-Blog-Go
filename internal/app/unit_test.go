package app

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"myblog/internal/config"
)

func TestPasswordStrengthPolicy(t *testing.T) {
	a := &App{}
	cases := []struct {
		password, username, want string
	}{
		{"Str0ng!Pass9", "alice", ""},
		{"A1!a2#bC", "x", ""},     // 至少三类且长度足够
		{"short1!A", "alice", ""}, // 8 位，存在特殊字符
		{"Aa1!aa", "alice", "pwd_len"},
		{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "x", "pwd_len"},
		{"alllowercase123", "x", "pwd_classes"},
		{"Alice#2026", "alice", "pwd_contain_name"},
		{"P@ssw0rd", "someone", "pwd_weak"},
		{"Password1", "x", "pwd_weak"},
		{"", "x", "pwd_len"},
	}
	for _, tc := range cases {
		if got := a.validatePasswordCode(tc.password, tc.username); got != tc.want {
			t.Errorf("password %q user %q => %q want %q", tc.password, tc.username, got, tc.want)
		}
	}
}

func TestBcryptLegacyPrefixAndTransparentRehash(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("Str0ng!Pass9"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	legacy := "$2y$" + string(hash[4:])
	if !verifyPassword("Str0ng!Pass9", legacy) {
		t.Fatal("legacy $2y$ hash must verify")
	}
	if verifyPassword("WrongPass!1", legacy) {
		t.Fatal("wrong password verified")
	}
	if !passwordNeedsRehash(legacy) {
		t.Fatal("$2y$ and non-default cost should transparently rehash after login")
	}
	standard, _ := bcrypt.GenerateFromPassword([]byte("Str0ng!Pass9"), bcrypt.DefaultCost)
	if passwordNeedsRehash(string(standard)) {
		t.Fatal("fresh default-cost $2a$ hash should not need rehash")
	}
	long := strings.Repeat("a", 72) + "suffix"
	longHash, err := bcrypt.GenerateFromPassword([]byte(long[:72]), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyPassword(long, string(longHash)) {
		t.Fatal("legacy bcrypt truncation at 72 bytes must remain compatible")
	}
}

func TestAuditSanitization(t *testing.T) {
	detail := map[string]any{
		"password": "plain", "smtp_password": "x", "access_token": "tok", "email_code": "123456",
		"account": "13800138000", "nested": map[string]any{"secret_value": "hide", "msg": "mail a@b.com phone 13912345678"},
		"content": "<b>keep raw a@b.com 13800138000</b>",
	}
	clean := sanitizeDetail(detail)
	for _, k := range []string{"password", "smtp_password", "access_token"} {
		if clean[k] != "***" {
			t.Errorf("%s not masked: %#v", k, clean[k])
		}
	}
	if clean["email_code"] != "***" {
		t.Errorf("email_code not masked: %#v", clean["email_code"])
	}
	if clean["account"] != "138****8000" {
		t.Errorf("phone not masked: %v", clean["account"])
	}
	nested := clean["nested"].(map[string]any)
	if nested["secret_value"] != "***" || strings.Contains(nested["msg"].(string), "a@b.com") || strings.Contains(nested["msg"].(string), "13912345678") {
		t.Fatalf("nested sanitization failed: %#v", nested)
	}
	if clean["content"] != "<b>keep raw a@b.com 13800138000</b>" {
		t.Fatalf("content snapshot must remain raw: %v", clean["content"])
	}
	if maskEmail("a@b.com") != "a***@b.com" || maskPhone("bad") != "***" {
		t.Fatal("mask helpers mismatch")
	}
}

func TestInputValidatorsAndCSRF(t *testing.T) {
	form := url.Values{}
	form.Set("n", "42")
	form.Set("badn", "12x")
	form.Set("text", "  "+strings.Repeat("鲸", 10)+"  ")
	form.Set("email", "a.b+tag@example.com")
	form.Set("bad_email", "not-an-email")
	form.Set("phone", "13800138000")
	form.Set("slug", "hello-go")
	form.Set("enum", "b")
	form.Set("password", " Pass!123 ")
	form.Set("nul", "abc\x00def")
	form.Set("long", strings.Repeat("x", 129))
	r := httptest.NewRequest(http.MethodPost, "/x?q=7", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := r.ParseForm(); err != nil {
		t.Fatal(err)
	}
	s := &reqState{r: r, sess: &Session{}}
	if s.inputInt("n", 9, fromPost) != 42 || s.inputInt("badn", 9, fromPost) != 9 || s.inputInt("q", 0, fromGet) != 7 {
		t.Fatal("integer validation mismatch")
	}
	if got := s.inputText("text", "", 5, fromPost); got != "鲸鲸鲸鲸鲸" {
		t.Fatalf("unicode truncation: %q", got)
	}
	if s.inputEmail("email", "", fromPost) != "a.b+tag@example.com" || s.inputEmail("bad_email", "", fromPost) != "" {
		t.Fatal("email validation mismatch")
	}
	if s.inputPhone("phone", "", fromPost) != "13800138000" || s.inputSlug("slug", "", fromPost) != "hello-go" || s.inputEnum("enum", []string{"a", "b"}, "a", fromPost) != "b" {
		t.Fatal("phone/slug/enum mismatch")
	}
	if s.postPassword("password", 128) != " Pass!123 " {
		t.Fatal("password must not be trimmed")
	}
	if s.postPassword("nul", 128) != "" || s.postPassword("long", 128) != "" {
		t.Fatal("NUL/overlong password must be rejected whole")
	}
	token := s.csrfToken()
	if len(token) < 32 {
		t.Fatal("csrf token too short")
	}
	form2 := url.Values{"_csrf": {token}}
	r2 := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(form2.Encode()))
	r2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_ = r2.ParseForm()
	s.r = r2
	if !s.csrfValid() {
		t.Fatal("valid CSRF token rejected")
	}
	form2.Set("_csrf", token+"x")
	r2.PostForm = form2
	if s.csrfValid() {
		t.Fatal("tampered token accepted")
	}
}

func TestClientIPAndThrottleKey(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "203.0.113.7:4242"
	r.Header.Set("X-Forwarded-For", "198.51.100.8, 10.0.0.1")
	if got := clientIP(r, map[string]string{}); got != "203.0.113.7" {
		t.Fatalf("header trusted while disabled: %q", got)
	}
	// 直连对端未命中可信代理 CIDR 时忽略转发标头，防止伪造来源影响限流/审计。
	if got := clientIP(r, map[string]string{"ip_header_enabled": "1", "ip_header_name": "X-Forwarded-For"}); got != "203.0.113.7" {
		t.Fatalf("untrusted peer must not supply forwarded header: %q", got)
	}
	trusted := map[string]string{
		"ip_header_enabled": "1", "ip_header_name": "X-Forwarded-For", "trusted_proxy_cidrs": "203.0.113.7/32",
	}
	if got := clientIP(r, trusted); got != "198.51.100.8" {
		t.Fatalf("first valid XFF hop expected from trusted proxy, got %q", got)
	}
	r.Header.Set("X-Forwarded-For", "not-an-ip, 198.51.100.9")
	if got := clientIP(r, trusted); got != "203.0.113.7" {
		t.Fatalf("invalid first hop must fall back to RemoteAddr: %q", got)
	}
	r.Header.Set("X-Real-IP", "198.51.100.10")
	trusted["ip_header_name"] = "X-Forwarded-For,X-Real-IP"
	if got := clientIP(r, trusted); got != "198.51.100.10" {
		t.Fatalf("later configured header should be tried after invalid first header: %q", got)
	}
	// 未显式配置 trusted_proxy_cidrs 时默认只信任本机回环代理。
	loop := httptest.NewRequest(http.MethodGet, "/", nil)
	loop.RemoteAddr = "127.0.0.1:5555"
	loop.Header.Set("X-Forwarded-For", "198.51.100.11")
	if got := clientIP(loop, map[string]string{"ip_header_enabled": "1", "ip_header_name": "X-Forwarded-For"}); got != "198.51.100.11" {
		t.Fatalf("default loopback trusted proxy should honor XFF, got %q", got)
	}
	if clientIPKey("2001:db8:1:2:aaaa::1") != clientIPKey("2001:db8:1:2:bbbb::2") || clientIPKey("2001:db8:1:2::1") != "2001:db8:1:2::" {
		t.Fatal("IPv6 /64 normalization mismatch")
	}
	if clientIPKey("::ffff:192.0.2.5") != "192.0.2.5" {
		t.Fatal("IPv4-mapped address must normalize as IPv4")
	}
}

// 1Panel OpenResty 容器经 Docker 网络连入 Go：默认不信任容器私网，显式配置可信 CIDR 后取真实客户端 IP。
func TestClientIP1PanelContainerProxy(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "172.17.0.1:53210"
	r.Header.Set("X-Forwarded-For", " 203.0.113.20 , 172.17.0.1")
	r.Header.Set("X-Real-IP", "203.0.113.20")

	// 仅开启信任标头、未把容器对端加入可信列表：仍回退直连地址，不默认信任 Docker 网段。
	if got := clientIP(r, map[string]string{"ip_header_enabled": "1", "ip_header_name": "X-Forwarded-For"}); got != "172.17.0.1" {
		t.Fatalf("container peer must not be trusted by default: %q", got)
	}
	// 关闭信任标头时即使可信列表命中也不读取标头。
	off := map[string]string{"ip_header_enabled": "0", "ip_header_name": "X-Forwarded-For", "trusted_proxy_cidrs": "172.17.0.0/16"}
	if got := clientIP(r, off); got != "172.17.0.1" {
		t.Fatalf("disabled header switch must ignore trusted list: %q", got)
	}
	// 显式把 Docker 网关/网段加入可信代理后，取 XFF 首跳真实客户端。
	on := map[string]string{"ip_header_enabled": "1", "ip_header_name": "X-Forwarded-For", "trusted_proxy_cidrs": "127.0.0.1/32, ::1/128, 172.17.0.0/16"}
	if got := clientIP(r, on); got != "203.0.113.20" {
		t.Fatalf("trusted docker subnet should honor XFF first hop: %q", got)
	}
	// 容器场景也常用 X-Real-IP；首跳非法后按配置顺序尝试下一标头，非法标头名跳过。
	realIPOnly := map[string]string{
		"ip_header_enabled": "1", "ip_header_name": "bad_header,X-Forwarded-For, X-Real-IP",
		"trusted_proxy_cidrs": "172.17.0.1/32",
	}
	r.Header.Set("X-Forwarded-For", "garbage, 203.0.113.21")
	if got := clientIP(r, realIPOnly); got != "203.0.113.20" {
		t.Fatalf("invalid XFF first hop should fall through to X-Real-IP: %q", got)
	}
	// 首跳空白、非法项、带端口等均回退直连地址。
	for _, bad := range []string{", 203.0.113.22", "   ", "unknown", "203.0.113.22:443", "[2001:db8::1", "203.0.113.22, 10.0.0.1"} {
		r.Header.Set("X-Forwarded-For", bad)
		r.Header.Del("X-Real-IP")
		want := "172.17.0.1"
		if bad == "203.0.113.22, 10.0.0.1" {
			want = "203.0.113.22"
		}
		if got := clientIP(r, on); got != want {
			t.Fatalf("XFF %q => %q want %q", bad, got, want)
		}
	}
	// 方括号 IPv6 首跳可识别并归一。
	r.Header.Set("X-Forwarded-For", " [2001:db8::7] , 172.17.0.1")
	if got := clientIP(r, on); got != "2001:db8::7" {
		t.Fatalf("bracketed IPv6 first hop: %q", got)
	}

	// 同名多行标头按出现顺序取首个非空行的首跳。
	multi := httptest.NewRequest(http.MethodGet, "/", nil)
	multi.RemoteAddr = "172.18.0.5:40000"
	multi.Header.Add("X-Forwarded-For", "203.0.113.30, 172.18.0.1")
	multi.Header.Add("X-Forwarded-For", "198.51.100.99")
	multiOpts := map[string]string{"ip_header_enabled": "1", "ip_header_name": "X-Forwarded-For", "trusted_proxy_cidrs": "172.18.0.0/16"}
	if got := clientIP(multi, multiOpts); got != "203.0.113.30" {
		t.Fatalf("multi-line XFF first value should win: %q", got)
	}

	// IPv4-mapped IPv6 直连对端与标头地址均归一为 IPv4。
	mapped := httptest.NewRequest(http.MethodGet, "/", nil)
	mapped.RemoteAddr = "[::ffff:172.18.0.5]:40000"
	mapped.Header.Set("X-Forwarded-For", "::ffff:203.0.113.31")
	if got := clientIP(mapped, multiOpts); got != "203.0.113.31" {
		t.Fatalf("IPv4-mapped peer/header should normalize: %q", got)
	}
	// 未命中可信列表的容器网段伪造 XFF 仍被忽略。
	mapped.Header.Set("X-Forwarded-For", "203.0.113.32")
	untrusted := map[string]string{"ip_header_enabled": "1", "ip_header_name": "X-Forwarded-For", "trusted_proxy_cidrs": "172.17.0.0/16"}
	if got := clientIP(mapped, untrusted); got != "172.18.0.5" {
		t.Fatalf("untrusted container network must ignore spoofed header: %q", got)
	}
	// 可信列表损坏时 fail-close，不信任任何标头。
	corrupt := map[string]string{"ip_header_enabled": "1", "ip_header_name": "X-Forwarded-For", "trusted_proxy_cidrs": "172.18.0.0/16,bad"}
	if got := clientIP(mapped, corrupt); got != "172.18.0.5" {
		t.Fatalf("corrupted trusted CIDR list must fail closed: %q", got)
	}
}

// 后台安全设置页与中英文语言包均提供 1Panel 容器反代配置提示，且不新增模板上下文键。
func TestAdminSecurity1PanelProxyHint(t *testing.T) {
	page, err := os.ReadFile(filepath.Join("..", "..", "web", "themes", "admin-default", "templates", "pages", "setting_security.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{
		`{{adminT "admin.security.ip_header_name_hint"}}`,
		`{{adminT "admin.security.proxy_1panel_hint"}}`,
		`name="trusted_proxy_cidrs"`,
		`172.17.0.0/16`,
		`X-Real-IP`,
	} {
		if !strings.Contains(string(page), marker) {
			t.Errorf("setting_security.html missing 1Panel proxy hint marker %q", marker)
		}
	}
	packs, _ := loadLangPacks(filepath.Join("..", "..", "web", "themes", "admin-default"))
	for _, code := range []string{"zh_CN", "en_US"} {
		for _, key := range []string{"admin.security.ip_header_name_hint", "admin.security.proxy_1panel_hint", "admin.security.trusted_proxies_invalid"} {
			if strings.TrimSpace(packs[code][key]) == "" {
				t.Errorf("%s language pack missing %s", code, key)
			}
		}
		msg := packs[code]["admin.security.proxy_1panel_hint"]
		if !strings.Contains(msg, "1Panel") || !strings.Contains(msg, "172.17.0.0/16") {
			t.Errorf("%s 1Panel hint lacks required config guidance: %q", code, msg)
		}
	}
}

func TestURLGeneratorRewriteAndCompatibility(t *testing.T) {
	a := &App{cfg: configWithBase("/blog")}
	s := &reqState{app: a, opts: map[string]string{"rewrite_enabled": "1"}}
	if got := a.urlFor(s, "post", map[string]any{"slug": "hello", "id": 3, "comment_page": 2}); got != "/blog/post/hello.html?comment_page=2" {
		t.Fatalf("rewrite post URL: %q", got)
	}
	if got := a.urlFor(s, "post", map[string]any{"slug": "", "id": 3}); got != "/blog/post/3.html" {
		t.Fatalf("id fallback URL: %q", got)
	}
	if got := a.urlFor(s, "page", map[string]any{"slug": "", "id": 8}); got != "/blog/page/8.html" {
		t.Fatalf("page fallback URL: %q", got)
	}
	if got := a.urlFor(s, "category", map[string]any{"slug": "go", "page": 2}); got != "/blog/category/go/page/2" {
		t.Fatalf("category URL: %q", got)
	}
	if got := a.urlFor(s, "search", map[string]any{"q": "迁移 a", "page": 2}); got != "/blog/search?page=2&q=%E8%BF%81%E7%A7%BB+a" {
		t.Fatalf("search URL: %q", got)
	}
	if got := a.urlFor(s, "custom", map[string]any{"path": "qqlogin/start"}); got != "/blog/qqlogin/start" {
		t.Fatalf("custom URL: %q", got)
	}
	if got := a.adminURL("post/list"); got != "/blog/admin/post/list" {
		t.Fatalf("admin URL: %q", got)
	}
	if got := a.adminURL("plugin/page&slug=hello-world-wasm"); got != "/blog/admin/plugin/page?slug=hello-world-wasm" {
		t.Fatalf("admin URL with query: %q", got)
	}
	if got := a.adminURL(""); got != "/blog/admin" {
		t.Fatalf("admin root URL: %q", got)
	}
	s.opts["rewrite_enabled"] = "0"
	if got := a.urlFor(s, "post", map[string]any{"slug": "hello", "comment_page": 2}); got != "/blog/index.php?r=post%2Fhello.html&comment_page=2" {
		t.Fatalf("compat post URL: %q", got)
	}
	if got := a.urlFor(s, "home", nil); got != "/blog/" {
		t.Fatalf("compat home URL: %q", got)
	}
}

func TestExternalMediaPolicyAndRenderingTag(t *testing.T) {
	hosts := sanitizeHostList([]string{"https://Images.Example.com/path", "*.cdn.example.com", "127.0.0.1", "localhost", "evil.com:8443", "user@evil.com", "a..b.com"})
	if len(hosts) != 2 || hosts[0] != "images.example.com" || hosts[1] != "*.cdn.example.com" {
		t.Fatalf("host normalization: %#v", hosts)
	}
	s := &reqState{app: &App{}, opts: map[string]string{}, cache: map[string]any{"imgHosts": hosts}}
	allowed := []string{
		"https://images.example.com/a.png?x=1",
		"https://i1.cdn.example.com/b.webp",
	}
	for _, u := range allowed {
		if !s.imgURLAllowed(u) {
			t.Errorf("expected allowed %s", u)
		}
	}
	denied := []string{
		"http://images.example.com/a.png", "https://images.example.com.evil/a", "https://cdn.example.com/a",
		"https://user@images.example.com/a", "https://images.example.com:8443/a", "https://images.example.com\\@evil/a",
		"https://images.example.com/a b", "javascript:alert(1)", "//images.example.com/a",
	}
	for _, u := range denied {
		if s.imgURLAllowed(u) {
			t.Errorf("expected denied %q", u)
		}
	}
	tag := s.extImgTag("https://images.example.com/a.png", `x" onerror="alert(1)`)
	if !strings.Contains(tag, `referrerpolicy="no-referrer"`) || strings.Contains(tag, `onerror="alert(1)"`) || !strings.Contains(tag, "&#34;") {
		t.Fatalf("unsafe ext img tag: %s", tag)
	}
	if s.extImgTag("https://evil.example/a.png", "x") != "" {
		t.Fatal("unapproved host must return empty string")
	}
	csp := s.cspHeader()
	if !strings.Contains(csp, "img-src 'self' data: https://images.example.com https://*.cdn.example.com;") || !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "object-src 'none'") {
		t.Fatalf("CSP mismatch: %s", csp)
	}
}

func TestJSONForScriptHexEscaping(t *testing.T) {
	js, err := jsonForScript(map[string]string{"v": `</script><img src=x onerror='1'&"`})
	if err != nil {
		t.Fatal(err)
	}
	text := string(js)
	if strings.ContainsAny(text, "<>'&") {
		t.Fatalf("unsafe characters remain in script JSON: %s", text)
	}
	if !strings.Contains(text, `\u003c/script\u003e`) || !strings.Contains(text, `\u0027`) || !strings.Contains(text, `\u0026`) {
		t.Fatalf("missing HEX escapes: %s", text)
	}
	// 结构引号必须保留，以便仍是合法 JSON。
	if !strings.HasPrefix(text, `{"v":"`) {
		t.Fatalf("structural JSON quotes were altered: %s", text)
	}
}

func TestThemeTemplatesParseAndAdminIntegrity(t *testing.T) {
	root := filepath.Join("..", "..", "web", "themes")
	a := &App{cfg: configForTest()}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	s := &reqState{app: a, r: req, opts: map[string]string{}, cache: map[string]any{}, sess: &Session{}}
	for _, kind := range []string{"default", "admin-default"} {
		dir := filepath.Join(root, kind)
		pack, err := s.loadThemePack(kind)
		if err != nil {
			t.Fatalf("load theme %s: %v", kind, err)
		}
		for _, pat := range []string{"templates/*.html", "templates/pages/*.html"} {
			files, _ := filepath.Glob(filepath.Join(dir, filepath.FromSlash(pat)))
			for _, f := range files {
				raw, err := os.ReadFile(f)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := template.New(filepath.Base(f)).Funcs(s.templateFuncs(pack)).Parse(string(raw)); err != nil {
					t.Errorf("template parse %s: %v", f, err)
				}
			}
		}
	}
	if err := a.validateAdminTheme(filepath.Join(root, "admin-default")); err != nil {
		t.Fatalf("default admin theme must pass security component validation: %v", err)
	}
	tmp := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmp, "templates", "pages"), 0o755); err != nil {
		t.Fatal(err)
	}
	layout := `{{define "layout"}}{{csrfField}}{{passwordConfirmDialog}}{{adminSecurityHead}}{{adminSecurityFoot}}{{template "content" .}}{{end}}`
	_ = os.WriteFile(filepath.Join(tmp, "templates", "layout.html"), []byte(layout), 0o600)
	_ = os.WriteFile(filepath.Join(tmp, "templates", "pages", "ok.html"), []byte(`{{define "content"}}<form method="post">{{csrfField}}</form>{{end}}`), 0o600)
	if err := a.validateAdminTheme(tmp); err != nil {
		t.Fatalf("complete synthetic admin theme rejected: %v", err)
	}
	_ = os.WriteFile(filepath.Join(tmp, "templates", "pages", "bad.html"), []byte(`{{define "content"}}<form method="post"><input name="x"></form>{{end}}`), 0o600)
	if err := a.validateAdminTheme(tmp); err == nil {
		t.Fatal("admin page form without csrfField must be rejected")
	}
	_ = os.Remove(filepath.Join(tmp, "templates", "pages", "bad.html"))
	_ = os.WriteFile(filepath.Join(tmp, "templates", "layout.html"), []byte(`{{define "layout"}}{{csrfField}}{{adminSecurityHead}}{{template "content" .}}{{end}}`), 0o600)
	if err := a.validateAdminTheme(tmp); err == nil {
		t.Fatal("admin theme missing passwordConfirmDialog/adminSecurityFoot must be rejected")
	}
}

func TestConfigDefaultsDoNotLowerSecurity(t *testing.T) {
	want := map[string]string{"login_max_fail": "5", "login_lock_minutes": "10", "session_timeout_minutes": "30", "log_retention_days": "180", "ip_header_enabled": "0", "debug": "0", "pwd_expire_enabled": "0", "pwd_history_count": "0", "img_ext_hosts": "[]"}
	got := map[string]string{}
	for _, d := range optionDefaults {
		got[d.Key] = d.Value
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("default %s=%q want %q", k, got[k], v)
		}
	}
	if effectiveLogRetention(30) != 180 || effectiveLogRetention(365) != 365 {
		t.Fatal("retention floor lowered")
	}
}

// 以下辅助只用于不访问数据库的渲染函数闭包构造。
func configForTest() config.Config {
	return config.Config{ThemeDir: filepath.Join("..", "..", "web", "themes"), AssetDir: filepath.Join("..", "..", "assets"), BasePath: ""}
}
func configWithBase(base string) config.Config {
	cfg := configForTest()
	cfg.BasePath = base
	return cfg
}
