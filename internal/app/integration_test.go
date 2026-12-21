package app

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"myblog/internal/config"
	"myblog/internal/lua"
	"myblog/internal/wasm"
)

const integrationAdminPassword = "R7sm#Qv2!Lm9"

type integrationEnv struct {
	app    *App
	cfg    config.Config
	dsn    string
	prefix string
}

func newIntegrationEnv(t *testing.T) *integrationEnv {
	t.Helper()
	prevLuaBudget, prevWasmBudget := runtimeLuaTimeout, runtimeWasmTimeout
	runtimeLuaTimeout, runtimeWasmTimeout = lua.MaxTimeout, wasm.MaxCallTimeout
	t.Cleanup(func() {
		runtimeLuaTimeout, runtimeWasmTimeout = prevLuaBudget, prevWasmBudget
	})
	dsn := strings.TrimSpace(os.Getenv("MYBLOG_TEST_DSN"))
	if dsn == "" {
		t.Skip("MYBLOG_TEST_DSN not set; real MySQL integration tests skipped")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	prefix := fmt.Sprintf("it%d_", time.Now().UnixNano()%1e12)
	cfg := config.Config{
		DSN: dsn, Prefix: prefix, Env: "production", Addr: "127.0.0.1:0",
		UploadDir: filepath.Join(tmp, "uploads"), PluginDir: filepath.Join(tmp, "plugins"),
		ThemeDir: filepath.Join(root, "web", "themes"), AssetDir: filepath.Join(root, "assets"),
		SessionStore: "mysql", InstallLock: filepath.Join(tmp, "installed.lock"),
	}
	ctx := context.Background()
	a, err := New(ctx, cfg)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	env := &integrationEnv{app: a, cfg: cfg, dsn: dsn, prefix: prefix}
	t.Cleanup(func() {
		_ = a.Close()
		db, err := sql.Open("mysql", dsn)
		if err != nil {
			return
		}
		defer db.Close()
		names := []string{"password_history", "users", "posts", "comments", "categories", "options", "verify_codes", "logs", "plugin_data"}
		for _, n := range names {
			_, _ = db.Exec("DROP TABLE IF EXISTS `" + prefix + n + "`")
		}
	})
	if _, err := a.InitAdmin(ctx, "admin", integrationAdminPassword, "测试站长", ""); err != nil {
		t.Fatalf("InitAdmin: %v", err)
	}
	return env
}

func TestIntegrationMySQLBaselineDefaultsAndInitLock(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()
	for k, want := range map[string]string{
		"login_max_fail": "5", "login_lock_minutes": "10", "session_timeout_minutes": "30",
		"log_retention_days": "180", "ip_header_enabled": "0", "debug": "0", "pwd_expire_enabled": "0",
		"pwd_history_count": "0", "img_ext_hosts": "[]", "active_theme": "default", "schema_version": "2",
		"require_signed_packages": "1",
	} {
		got, err := env.app.GetOption(ctx, k, "")
		if err != nil || got != want {
			t.Errorf("default option %s=%q err=%v want %q", k, got, err, want)
		}
	}
	u, err := env.app.db.Query("users").Where("username", "=", "admin").First(ctx)
	if err != nil || u == nil {
		t.Fatalf("admin row: %v", err)
	}
	user := userFromRow(u)
	if user.Role != "admin" || !strings.HasPrefix(user.Password, "$2a$10$") || !verifyPassword(integrationAdminPassword, user.Password) {
		t.Fatalf("admin persisted incorrectly role=%s hash=%q", user.Role, user.Password[:min(len(user.Password), 7)])
	}
	if _, err := env.app.InitAdmin(ctx, "admin2", "Xy7#Qm2!Lp9", "", ""); err == nil {
		t.Fatal("second initialization must be refused by lock/admin guard")
	}
}

func TestIntegrationSecretProtectionAtRest(t *testing.T) {
	env := newIntegrationEnv(t)
	a := env.app
	ctx := context.Background()

	key := "plugin_smtp-mailer_password"
	plain := "smtp-auth-code-9x"
	if err := a.SetOption(ctx, key, plain); err != nil {
		t.Fatal(err)
	}
	row, err := a.db.Query("options").Where("option_key", "=", key).First(ctx, "option_value")
	if err != nil || row == nil {
		t.Fatalf("read stored option: %v", err)
	}
	stored := row.Str("option_value")
	if !strings.HasPrefix(stored, optionCipherPrefix) || strings.Contains(stored, plain) {
		t.Fatalf("sensitive option not encrypted at rest: %q", stored)
	}
	if got, err := a.GetOption(ctx, key, ""); err != nil || got != plain {
		t.Fatalf("GetOption decrypt mismatch: got=%q err=%v", got, err)
	}
	opts, err := a.loadOptions(ctx)
	if err != nil || opts[key] != plain {
		t.Fatalf("loadOptions decrypt mismatch: got=%q err=%v", opts[key], err)
	}
	if err := a.SetOption(ctx, "plugin_smtp-mailer_host", "smtp.example.com"); err != nil {
		t.Fatal(err)
	}
	if row, err = a.db.Query("options").Where("option_key", "=", "plugin_smtp-mailer_host").First(ctx, "option_value"); err != nil || row == nil || row.Str("option_value") != "smtp.example.com" {
		t.Fatalf("non-sensitive option should remain plaintext: err=%v", err)
	}

	// 历史明文行迁移过渡期兼容读取。
	if _, err := a.db.Query("options").Where("option_key", "=", key).Update(ctx, map[string]any{"option_value": "legacy-plain-pass"}); err != nil {
		t.Fatal(err)
	}
	if got, err := a.GetOption(ctx, key, ""); err != nil || got != "legacy-plain-pass" {
		t.Fatalf("legacy plaintext option rejected: got=%q err=%v", got, err)
	}
	if opts, err = a.loadOptions(ctx); err != nil || opts[key] != "legacy-plain-pass" {
		t.Fatalf("loadOptions legacy plaintext mismatch: got=%q err=%v", opts[key], err)
	}

	// 密文损坏时 fail-close：GetOption 回退并报错，loadOptions 不暴露密文。
	if _, err := a.db.Query("options").Where("option_key", "=", key).Update(ctx, map[string]any{"option_value": "enc:v1:AAAA"}); err != nil {
		t.Fatal(err)
	}
	got, err := a.GetOption(ctx, key, "fallback")
	if err == nil || got != "fallback" || strings.Contains(got, optionCipherPrefix) {
		t.Fatalf("corrupt ciphertext must fail closed: got=%q err=%v", got, err)
	}
	if opts, err = a.loadOptions(ctx); err != nil {
		t.Fatalf("loadOptions with corrupt ciphertext: %v", err)
	}
	if v, exists := opts[key]; exists && (v == "enc:v1:AAAA" || strings.Contains(v, optionCipherPrefix)) {
		t.Fatalf("loadOptions exposed ciphertext: %q", v)
	}

	// 新验证码写入必须是 8 位 HMAC 标签，核验用明文输入匹配标签；历史 6 位明文行仍兼容。
	req := httptest.NewRequest(http.MethodPost, "/forgot", nil)
	req.RemoteAddr = "203.0.113.77:1234"
	s := &reqState{app: a, ctx: ctx, opts: opts, w: httptest.NewRecorder(), r: req, sess: &Session{}, cache: map[string]any{}}
	target := "tag@example.com"
	code := "654321"
	if err := s.recordVerifySent("register", target, code, "email", 600); err != nil {
		t.Fatal(err)
	}
	tagRow, err := a.db.Query("verify_codes").Where("target", "=", target).OrderBy("id", "DESC").First(ctx, "code")
	if err != nil || tagRow == nil {
		t.Fatalf("read verification row: %v", err)
	}
	storedCode := tagRow.Str("code")
	if storedCode == code || !isVerifyCodeTag(storedCode) || storedCode != a.verifyCodeTag(code) {
		t.Fatalf("verification code not stored as HMAC tag: %q", storedCode)
	}
	if a.verifyConsume(s, "register", target, "000000", "email") {
		t.Fatal("wrong code matched new tag")
	}
	if !a.verifyConsume(s, "register", target, code, "email") {
		t.Fatal("tagged verification code not accepted")
	}
	if a.verifyConsume(s, "register", target, code, "email") {
		t.Fatal("tagged verification code consumed twice")
	}
	now := a.now()
	if _, err := a.db.Query("verify_codes").Insert(ctx, map[string]any{"scene": "profile", "target": "legacy@example.com", "code": "493817", "channel": "email", "expires_at": now.Add(10 * time.Minute), "used": 0, "attempts": 0, "created_at": now}); err != nil {
		t.Fatal(err)
	}
	if !a.verifyConsume(s, "profile", "legacy@example.com", "493817", "email") {
		t.Fatal("legacy 6-digit plaintext verification row rejected")
	}
}

type testClient struct {
	t      *testing.T
	client *http.Client
	base   string
}

func newTestClient(t *testing.T, base string) *testClient {
	jar, _ := cookiejar.New(nil)
	return &testClient{t: t, base: base, client: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *testClient) get(path string) (*http.Response, string) {
	c.t.Helper()
	resp, err := c.client.Get(c.base + path)
	if err != nil {
		c.t.Fatalf("GET %s: %v", path, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, string(body)
}

var csrfInputPattern = regexp.MustCompile(`name="_csrf" value="([^"]+)"`)

func (c *testClient) csrf(path string) string {
	c.t.Helper()
	resp, body := c.get(path)
	if resp.StatusCode != http.StatusOK {
		c.t.Fatalf("GET %s for csrf status=%d", path, resp.StatusCode)
	}
	m := csrfInputPattern.FindStringSubmatch(body)
	if len(m) != 2 {
		c.t.Fatalf("no csrf token on %s", path)
	}
	return m[1]
}

func (c *testClient) post(path string, form url.Values) (*http.Response, string) {
	c.t.Helper()
	resp, err := c.client.PostForm(c.base+path, form)
	if err != nil {
		c.t.Fatalf("POST %s: %v", path, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, string(body)
}

func TestIntegrationHTTPAuthCSRFPostAndRender(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()
	server := httptest.NewServer(env.app)
	defer server.Close()
	anon := newTestClient(t, server.URL)
	resp, home := anon.get("/")
	if resp.StatusCode != http.StatusOK || !strings.Contains(home, "<title>个人博客</title>") {
		t.Fatalf("home status=%d bodylen=%d", resp.StatusCode, len(home))
	}
	// 缺少/伪造 CSRF 的写请求必须在统一中间件被拒绝。
	resp, _ = anon.post("/login", url.Values{"account": {"admin"}, "password": {integrationAdminPassword}})
	if resp.StatusCode != 419 {
		t.Fatalf("missing CSRF status=%d want 419", resp.StatusCode)
	}
	admin := newTestClient(t, server.URL)
	adminToken := admin.csrf("/login")
	resp, _ = admin.post("/login", url.Values{"_csrf": {adminToken}, "account": {"admin"}, "password": {integrationAdminPassword}})
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/admin" {
		t.Fatalf("admin login status=%d loc=%s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, dash := admin.get("/admin/dashboard")
	if resp.StatusCode != http.StatusOK || !strings.Contains(dash, "仪表盘") || !strings.Contains(dash, `class="stat-grid"`) || !strings.Contains(dash, "最近动态") {
		t.Fatalf("dashboard status=%d", resp.StatusCode)
	}
	// 旧 PHP 后台地址不再兼容：不再接受 user/index.php?m=...，且不跳转到新后台。
	if legacyResp, _ := admin.get("/user/index.php?m=post/edit&id=1"); legacyResp.StatusCode != http.StatusNotFound {
		t.Fatalf("legacy PHP admin route status=%d, want 404", legacyResp.StatusCode)
	}
	// 写动作只允许 POST；GET 到写动作必须 405，而不是以缺省值覆盖数据。
	resp, _ = admin.get("/admin/post/top?id=1")
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "POST" {
		t.Fatalf("write action GET status=%d Allow=%q", resp.StatusCode, resp.Header.Get("Allow"))
	}
	// 公开注册只能产生 role=user，即使表单伪造 role=admin。
	alice := newTestClient(t, server.URL)
	token := alice.csrf("/register")
	resp, _ = alice.post("/register", url.Values{"_csrf": {token}, "username": {"alice"}, "nickname": {"小爱"}, "email": {"alice@example.com"}, "role": {"admin"}, "password": {"Str0ng!Pass9"}, "password2": {"Str0ng!Pass9"}})
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/login" {
		t.Fatalf("register status=%d loc=%s", resp.StatusCode, resp.Header.Get("Location"))
	}
	row, err := env.app.db.Query("users").Where("username", "=", "alice").First(ctx)
	if err != nil || row == nil {
		t.Fatalf("alice missing: %v", err)
	}
	if row.Str("role") != "user" || !strings.HasPrefix(row.Str("password"), "$2a$10$") {
		t.Fatalf("public registration role/hash invalid: %s %s", row.Str("role"), row.Str("password"))
	}
	// 普通用户进入后台自身有 read 能力，但用户管理动作必须服务端 403。
	aliceLogin := alice.csrf("/login")
	resp, _ = alice.post("/login", url.Values{"_csrf": {aliceLogin}, "account": {"alice"}, "password": {"Str0ng!Pass9"}})
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("alice login status=%d", resp.StatusCode)
	}
	resp, _ = alice.get("/admin/user/list")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("alice user/list status=%d want 403", resp.StatusCode)
	}
	// 管理员保存真实 Markdown 正文；脚本/事件属性/javascript: 链接与未授权外链图全部被统一出口中和。
	postToken := admin.csrf("/admin/post/edit")
	body := "# 迁移验收\n\n> [!tip] 标题\n> 正文 $x|y$ 与 `inline`\n\n| A | B |\n|---|---|\n| $a|b$ | `|` |\n\n<script>alert('xss')</script><img src=x onerror=alert(1)>\n\n[坏](javascript:alert(1)) [好](https://example.com)\n\n![图](https://images.example.com/a.png)"
	resp, _ = admin.post("/admin/post/save", url.Values{"_csrf": {postToken}, "id": {"0"}, "revision": {""}, "title": {"迁移验收文章"}, "slug": {"hello-go"}, "category_id": {"1"}, "status": {"published"}, "content": {body}, "excerpt": {""}, "cover": {""}, "editor_ajax": {"0"}})
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("post save status=%d", resp.StatusCode)
	}
	resp, article := anon.get("/post/hello-go.html")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("article status=%d", resp.StatusCode)
	}
	for _, want := range []string{`class="callout callout-tip"`, `<span class="tex-inline">x|y</span>`, `class="table-wrap"`, `<a href="https://example.com" rel="noopener">好</a>`} {
		if !strings.Contains(article, want) {
			t.Errorf("rendered article missing %q", want)
		}
	}
	for _, bad := range []string{"<script>alert", "onerror=", "javascript:alert", "<img src=x", `src="https://images.example.com/a.png"`} {
		if strings.Contains(article, bad) {
			t.Errorf("sanitizer failed to remove %q", bad)
		}
	}
	csp := resp.Header.Get("Content-Security-Policy")
	if csp == "" || !strings.Contains(csp, "img-src 'self' data:;") || !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("unexpected CSP: %q", csp)
	}
	if err := env.app.SetOption(ctx, "img_ext_hosts", `["images.example.com"]`); err != nil {
		t.Fatal(err)
	}
	resp, article = anon.get("/post/hello-go.html")
	if !strings.Contains(article, `src="https://images.example.com/a.png"`) || !strings.Contains(article, `referrerpolicy="no-referrer"`) {
		t.Fatal("approved external image was not emitted via extImgTag")
	}
	if csp = resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "img-src 'self' data: https://images.example.com;") {
		t.Fatalf("authorized host not reflected in CSP: %q", csp)
	}
}

func TestIntegrationRealMySQLConcurrency(t *testing.T) {
	env := newIntegrationEnv(t)
	a := env.app
	ctx := context.Background()
	opts, err := a.loadOptions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := hashPassword("Fine#Pass9x")
	now := a.now()
	bobID, err := a.writeUser(ctx, nil, false, 0, map[string]any{
		"username": "bob", "nickname": "Bob", "password": hash, "email": nil, "phone": "", "avatar": "", "signature": "",
		"role": "user", "status": 1, "is_banned": 0, "is_deleted": 0, "password_changed_at": now, "login_fail": 0, "locked_until": nil, "created_at": now,
	})
	if err != nil {
		t.Fatal(err)
	}
	// 并发错误口令：账号命名锁 + 持久化自增，连续 8 次后仅触发一次锁定且计数最终为 0。
	const attempts = 8
	results := make(chan LoginResult, attempts)
	var wg sync.WaitGroup
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/login", nil)
			req.RemoteAddr = fmt.Sprintf("198.51.100.%d:1234", i+1)
			s := &reqState{app: a, ctx: ctx, opts: opts, w: httptest.NewRecorder(), r: req, sess: &Session{}, cache: map[string]any{}}
			results <- s.attemptLogin("bob", "WrongPass!123")
		}(i)
	}
	wg.Wait()
	close(results)
	for res := range results {
		if res.OK || res.Code != "invalid_credentials" {
			t.Fatalf("wrong-password attempt returned unexpected %#v", res)
		}
	}
	urow, err := a.db.Query("users").Where("id", "=", bobID).First(ctx)
	if err != nil || urow == nil {
		t.Fatal(err)
	}
	if urow.Int("login_fail") != 0 || urow.Time("locked_until").Before(now) {
		t.Fatalf("lock not persisted: login_fail=%d locked_until=%v", urow.Int("login_fail"), urow.Time("locked_until"))
	}
	lockedLogs, err := a.db.Query("logs").Where("action", "=", "user.locked").Count(ctx)
	if err != nil || lockedLogs != 1 {
		t.Fatalf("expected exactly one user.locked audit under concurrency, got %d err=%v", lockedLogs, err)
	}
	// 锁定期内即使口令正确也统一返回认证失败。
	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	req.RemoteAddr = "203.0.113.55:1234"
	s := &reqState{app: a, ctx: ctx, opts: opts, w: httptest.NewRecorder(), r: req, sess: &Session{}, cache: map[string]any{}}
	if res := s.attemptLogin("bob", "Fine#Pass9x"); res.OK || res.Code != "invalid_credentials" {
		t.Fatalf("locked account accepted password: %#v", res)
	}
	// 验证码并发消费：同一最新码只能成功一次，其余回放全部失败。
	code := "493817"
	if _, err := a.db.Query("verify_codes").Insert(ctx, map[string]any{"scene": "register", "target": "cap@example.com", "code": code, "channel": "email", "expires_at": now.Add(10 * time.Minute), "used": 0, "attempts": 0, "created_at": now}); err != nil {
		t.Fatal(err)
	}
	const consumes = 20
	var wins atomic.Int32
	for i := 0; i < consumes; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/forgot", nil)
			req.RemoteAddr = "203.0.113.9:1234"
			s := &reqState{app: a, ctx: ctx, opts: opts, w: httptest.NewRecorder(), r: req, sess: &Session{}, cache: map[string]any{}}
			if a.verifyConsume(s, "register", "cap@example.com", code, "email") {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("verification code consumed %d times, want exactly 1", wins.Load())
	}
	// 错误次数达到上限即作废：缺省容忍 2 次，之后正确码也不可通过。
	second := "581204"
	if _, err := a.db.Query("verify_codes").Insert(ctx, map[string]any{"scene": "reset", "target": "13700001111", "code": second, "channel": "sms", "expires_at": now.Add(10 * time.Minute), "used": 0, "attempts": 0, "created_at": now}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/forgot", nil)
		req.RemoteAddr = "203.0.113.10:1234"
		s := &reqState{app: a, ctx: ctx, opts: opts, w: httptest.NewRecorder(), r: req, sess: &Session{}, cache: map[string]any{}}
		if a.verifyConsume(s, "reset", "13700001111", "000000", "sms") {
			t.Fatal("wrong verification code consumed")
		}
	}
	req = httptest.NewRequest(http.MethodPost, "/forgot", nil)
	req.RemoteAddr = "203.0.113.10:1234"
	s = &reqState{app: a, ctx: ctx, opts: opts, w: httptest.NewRecorder(), r: req, sess: &Session{}, cache: map[string]any{}}
	if a.verifyConsume(s, "reset", "13700001111", second, "sms") {
		t.Fatal("voided verification code still accepted")
	}
	// 审计日志 append-only：业务查询构造器没有修改/删除日志的通道，到期清理是唯一删除路径。
	if _, err := a.db.Query("logs").Where("id", "=", 1).Update(ctx, map[string]any{"action": "tampered"}); err == nil {
		t.Fatal("logs UPDATE was not rejected")
	}
	if _, err := a.db.Query("logs").Where("id", "=", 1).Delete(ctx); err == nil {
		t.Fatal("logs DELETE was not rejected")
	}
	if _, err := a.db.Query("logs").Upsert(ctx, map[string]any{"id": 1, "action": "tampered"}, []string{"action"}); err == nil {
		t.Fatal("logs UPSERT was not rejected")
	}
	if _, err := a.db.Query("logs").Insert(ctx, map[string]any{"user_id": 0, "role": "guest", "category": "security", "action": "test.expired", "result": "success", "detail": "{}", "ip": "", "ua": "", "created_at": now.Add(-200 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	purged, err := a.db.PurgeLogsBefore(ctx, now.Add(-180*24*time.Hour))
	if err != nil || purged < 1 {
		t.Fatalf("retention purge removed=%d err=%v", purged, err)
	}
	var verifyDetails []string
	rows, _ := a.db.Query("logs").Where("action", "=", "verify.check").Select(ctx, "detail")
	for _, r := range rows {
		verifyDetails = append(verifyDetails, r.Str("detail"))
	}
	for _, d := range verifyDetails {
		if strings.Contains(d, code) || strings.Contains(d, "cap@example.com") {
			t.Fatalf("verification secret/email leaked into audit detail: %s", d)
		}
	}
}

func TestIntegrationLuaRuntimeHookAndFailClose(t *testing.T) {
	env := newIntegrationEnv(t)
	a := env.app
	ctx := context.Background()
	root := filepath.Dir(filepath.Dir(env.cfg.ThemeDir))
	helloDir := filepath.Join(env.cfg.PluginDir, "hello-world")
	if err := os.MkdirAll(helloDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"plugin.json", "main.lua"} {
		raw, err := os.ReadFile(filepath.Join(root, "plugins", "hello-world", name))
		if err != nil {
			t.Fatalf("read example plugin: %v", err)
		}
		if err := os.WriteFile(filepath.Join(helloDir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// comment-close 示例已移除，拦截型 fail-close 改用临时 Lua 夹具验证。
	const fixture = "comment-fixture"
	fixtureDir := filepath.Join(env.cfg.PluginDir, fixture)
	if err := os.MkdirAll(fixtureDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"plugin.json": `{"slug":"comment-fixture","name":"Comment Interceptor Fixture","version":"1.0.0","hooks":["comment_pre_save"]}`,
		"main.lua": `blog.on("comment_pre_save", function(ctx)
    if ctx.post_id == 7 then
        return { allow = false }
    end
    return { allow = true }
end)`,
	} {
		if err := os.WriteFile(filepath.Join(fixtureDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.SetOption(ctx, "active_plugins", `["hello-world","comment-fixture"]`); err != nil {
		t.Fatal(err)
	}
	for _, slug := range []string{"hello-world", fixture} {
		if err := a.loadRuntimePlugin(ctx, slug); err != nil {
			t.Fatalf("load %s: %v", slug, err)
		}
	}
	defer func() {
		for _, slug := range []string{"hello-world", fixture} {
			if a.bus != nil {
				a.bus.RemoveOwner(slug)
			}
			a.unloadRuntimeExtension(slug)
		}
	}()
	server := httptest.NewServer(a)
	defer server.Close()
	client := newTestClient(t, server.URL)
	resp, page := client.get("/")
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, `class="lua-hello"`) || !strings.Contains(page, "Hello from Lua") {
		t.Fatalf("Lua front_footer hook output missing status=%d len=%d", resp.StatusCode, len(page))
	}
	// 拦截型 Lua 回调：夹具拒绝 post_id=7 时返回错误并经事件总线 fail-close，调用方因此拒绝写入。
	opts, _ := a.loadOptions(ctx)
	req := httptest.NewRequest(http.MethodPost, "/comment/save", nil)
	req.RemoteAddr = "203.0.113.30:1234"
	s := &reqState{app: a, ctx: ctx, opts: opts, w: httptest.NewRecorder(), r: req, sess: &Session{}, cache: map[string]any{}}
	data := map[string]any{"post_id": uint64(7), "user_id": uint64(2), "parent_id": uint64(0), "content": "hello"}
	if result := a.applyFilterValue(s, "comment_pre_save", data); result != nil {
		t.Fatalf("closed post should fail-close comment_pre_save, got %#v", result)
	}
	openData := map[string]any{"post_id": uint64(8), "user_id": uint64(2), "parent_id": uint64(0), "content": "hello"}
	if result := a.applyFilterValue(s, "comment_pre_save", openData); result == nil {
		t.Fatal("open post should pass comment_pre_save")
	}
	// 运行时被关闭后回调调用失败，拦截型钩子必须 fail-close 而非旁路放行。
	a.unloadRuntimeExtension(fixture)
	if result := a.applyFilterValue(s, "comment_pre_save", openData); result != nil {
		t.Fatalf("closed Lua runtime must fail-close interceptor, got %#v", result)
	}
}
