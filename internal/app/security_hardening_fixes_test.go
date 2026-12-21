package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"myblog/internal/hook"
	"myblog/internal/lua"
	"myblog/internal/store"
)

func commentWriteStateWithBus(bus *hook.Bus) *reqState {
	return &reqState{app: &App{bus: bus}, ctx: context.Background(), opts: map[string]string{}, cache: map[string]any{}}
}

func TestCommentWriteAllowedFailCloseOnCallbackFaults(t *testing.T) {
	cases := []struct {
		name string
		bus  func() *hook.Bus
	}{
		{"error", func() *hook.Bus {
			bus := hook.NewBus()
			if err := bus.OnOwned("guard", "comment_write_allowed", 10, hook.FailClose, func(ctx context.Context, args ...any) (any, error) {
				return true, errors.New("plugin failure")
			}); err != nil {
				t.Fatal(err)
			}
			return bus
		}},
		{"panic", func() *hook.Bus {
			bus := hook.NewBus()
			if err := bus.OnOwned("guard", "comment_write_allowed", 10, hook.FailClose, func(ctx context.Context, args ...any) (any, error) {
				panic("plugin panic")
			}); err != nil {
				t.Fatal(err)
			}
			return bus
		}},
		{"timeout", func() *hook.Bus {
			bus := hook.NewBus(hook.WithDefaultTimeout(20 * time.Millisecond))
			if err := bus.OnOwned("guard", "comment_write_allowed", 10, hook.FailClose, func(ctx context.Context, args ...any) (any, error) {
				select {
				case <-ctx.Done():
					return true, ctx.Err()
				case <-time.After(2 * time.Second):
					return true, nil
				}
			}); err != nil {
				t.Fatal(err)
			}
			return bus
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := commentWriteStateWithBus(tc.bus())
			if s.commentWriteAllowed("create", 4, 0) {
				t.Fatalf("fail-close callback fault (%s) must deny comment write", tc.name)
			}
			if s.commentWriteAllowed("update", 4, 11) || s.commentWriteAllowed("delete", 4, 11) {
				t.Fatalf("fail-close callback fault (%s) must deny update/delete", tc.name)
			}
		})
	}

	allowBus := hook.NewBus()
	if err := allowBus.OnOwned("guard", "comment_write_allowed", 10, hook.FailClose, func(ctx context.Context, args ...any) (any, error) {
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	if !commentWriteStateWithBus(allowBus).commentWriteAllowed("create", 4, 0) {
		t.Fatal("healthy allow callback must still allow comment write")
	}
	denyBus := hook.NewBus()
	if err := denyBus.OnOwned("guard", "comment_write_allowed", 10, hook.FailClose, func(ctx context.Context, args ...any) (any, error) {
		return false, nil
	}); err != nil {
		t.Fatal(err)
	}
	if commentWriteStateWithBus(denyBus).commentWriteAllowed("create", 4, 0) {
		t.Fatal("healthy deny callback must deny comment write")
	}
}

func TestCommentWriteAllowedClosedRuntimeFailsClosed(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"plugin.json": `{"slug":"comment-guard","name":"Comment Guard","version":"1.0.0","hooks":["comment_write_allowed"]}`,
		"main.lua":    `blog.on("comment_write_allowed", function(ctx) return true end)`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rt, err := lua.LoadPlugin(context.Background(), dir, nil, lua.Options{})
	if err != nil {
		t.Fatalf("load lua fixture: %v", err)
	}
	defer rt.Close()
	a := &App{bus: hook.NewBus()}
	if err := a.registerRuntimeHooksLocked("comment-guard", luaHookInvoker{rt: rt}, rt.RegisteredHooks()); err != nil {
		t.Fatalf("register runtime hooks: %v", err)
	}
	s := &reqState{app: a, ctx: context.Background(), opts: map[string]string{}, cache: map[string]any{}}
	if !s.commentWriteAllowed("create", 4, 0) {
		t.Fatal("open Lua runtime allow hook should permit comment write")
	}
	rt.Close()
	// 运行时关闭后回调调用失败，comment_write_allowed 必须 fail-close 拒绝写入。
	if s.commentWriteAllowed("create", 4, 0) {
		t.Fatal("closed Lua runtime must deny comment write")
	}
	if s.commentWriteAllowed("update", 4, 11) {
		t.Fatal("closed Lua runtime must deny comment update")
	}
}

func TestAdminSettingOptsExcludeSensitiveKeys(t *testing.T) {
	s := &reqState{opts: map[string]string{
		"site_name": "站点", "site_motto": "motto", "site_description": "desc", "site_keywords": "kw",
		"posts_per_page": "10", "timezone": "Asia/Shanghai", "admin_locale": "zh_CN",
		"post_audit": "0", "comment_audit": "0", "comments_closed": "0", "rewrite_enabled": "1",
		"register_disabled": "0", "login_max_fail": "5", "login_lock_minutes": "10",
		"session_timeout_minutes": "30", "log_retention_days": "180", "pwd_expire_days": "90",
		"pwd_history_count": "0", "pwd_expire_enabled": "0", "ip_header_enabled": "0",
		"ip_header_name": "X-Forwarded-For", "debug": "0", "require_signed_packages": "1",
		"plugin_smtp-mailer_password":         "smtp-auth-secret-1",
		"plugin_aliyun-sms_access_key_secret": "aliyun-access-secret-2",
		"plugin_qq-login_appkey":              "qq-appkey-secret-3",
		"plugin_qq-login_secret":              "qq-secret-4",
		"plugin_custom_secret":                "custom-secret-5",
		"plugin_demo_host":                    "demo-host",
		"active_plugins":                      `["demo"]`,
		"active_admin_theme":                  "admin-custom",
	}}
	safe := adminSettingOpts(s)
	for key, value := range safe {
		if strings.HasPrefix(key, "plugin_") {
			t.Errorf("admin setting opts leaked plugin key %q", key)
		}
		if strings.Contains(value, "secret") {
			t.Errorf("admin setting opts leaked sensitive value for %q", key)
		}
	}
	for _, want := range []string{
		"site_name", "site_motto", "site_description", "site_keywords", "posts_per_page",
		"timezone", "admin_locale", "post_audit", "comment_audit", "comments_closed",
		"rewrite_enabled", "register_disabled", "login_max_fail", "login_lock_minutes",
		"session_timeout_minutes", "log_retention_days", "pwd_expire_days", "pwd_history_count",
		"pwd_expire_enabled", "ip_header_enabled", "ip_header_name", "debug", "require_signed_packages",
	} {
		if safe[want] != s.opts[want] {
			t.Errorf("safe option %q missing or altered: got %q want %q", want, safe[want], s.opts[want])
		}
	}
	for _, forbidden := range []string{"active_plugins", "active_admin_theme", "plugin_demo_host"} {
		if _, ok := safe[forbidden]; ok {
			t.Errorf("admin setting opts exposed non-whitelisted key %q", forbidden)
		}
	}
}

func TestBuiltinPluginSettingsFormsRequireConfirmPassword(t *testing.T) {
	app := testSecretApp()
	formsPattern := regexp.MustCompile(`(?s)<form\b[^>]*>`)
	cases := []struct {
		name      string
		build     func(*reqState) string
		wantForms int
	}{
		{"smtp", func(s *reqState) string { return app.pluginPageSMTP(s) }, 2},
		{"aliyun", func(s *reqState) string { return app.pluginPageAliyun(s) }, 1},
		{"qq", func(s *reqState) string { return app.pluginPageQQ(s) }, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/admin/plugin/page", nil)
			s := &reqState{app: app, r: req, ctx: req.Context(), opts: map[string]string{}, cache: map[string]any{}, sess: &Session{}}
			page := tc.build(s)
			tags := formsPattern.FindAllString(page, -1)
			if len(tags) != tc.wantForms {
				t.Fatalf("expected %d forms, got %d: %s", tc.wantForms, len(tags), page)
			}
			for _, tag := range tags {
				if !strings.Contains(tag, "data-confirm-password") {
					t.Errorf("form lacks data-confirm-password: %s", tag)
				}
			}
		})
	}
}

func TestParsePostBodyMultipartCleanup(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp)
	t.Setenv("TEMP", tmp)

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("file", "large.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(bytes.Repeat([]byte("a"), 9<<20)); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/login", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	cleanup, err := parsePostBody(req)
	if err != nil {
		t.Fatalf("parse multipart: %v", err)
	}
	if cleanup == nil {
		t.Fatal("parsePostBody must return a cleanup function")
	}
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("expected multipart temp file to be created for >8MiB part")
	}
	cleanup()
	entries, err = os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("multipart cleanup left %d temp files", len(entries))
	}

	badReq := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("not a multipart body"))
	badReq.Header.Set("Content-Type", "multipart/form-data; boundary=missing")
	badCleanup, err := parsePostBody(badReq)
	if err == nil {
		t.Fatal("malformed multipart body must fail parsing")
	}
	if badCleanup == nil {
		t.Fatal("failed multipart parse must still return cleanup")
	}
	badCleanup()
}

// 依赖真实 MySQL；未设置 MYBLOG_TEST_DSN 时整例跳过。
func TestIntegrationMultipartCSRFRejectionCleansTempFiles(t *testing.T) {
	env := newIntegrationEnv(t)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp)
	t.Setenv("TEMP", tmp)
	server := httptest.NewServer(env.app)
	defer server.Close()

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("file", "large.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(bytes.Repeat([]byte("b"), 9<<20)); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, server.URL+"/login", bytes.NewReader(body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 419 {
		t.Fatalf("missing CSRF should be rejected with 419, got %d", resp.StatusCode)
	}
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("CSRF rejection leaked %d multipart temp files", len(entries))
	}
}

// 依赖真实 MySQL；未设置 MYBLOG_TEST_DSN 时整例跳过。
func TestIntegrationWithLockBoundedConcurrencyAndTimeout(t *testing.T) {
	env := newIntegrationEnv(t)
	db := env.app.db
	ctx := context.Background()

	// 槽位被占满时：取消的 ctx 立即返回 context.Canceled，等待超时返回 ErrLockTimeout。
	hold := make(chan struct{})
	acquired := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			err := db.WithLock(ctx, fmt.Sprintf("hold_%d", i), 5, func() error {
				acquired <- struct{}{}
				<-hold
				return nil
			})
			if err != nil {
				t.Errorf("hold lock %d failed: %v", i, err)
			}
		}(i)
	}
	for i := 0; i < 8; i++ {
		select {
		case <-acquired:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for lock slots")
		}
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	ran := false
	if err := db.WithLock(canceled, "cancel_wait", 5, func() error { ran = true; return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx should return context.Canceled, got %v", err)
	}
	if ran {
		t.Fatal("callback ran despite canceled ctx while slots were full")
	}
	start := time.Now()
	if err := db.WithLock(ctx, "timeout_wait", 1, func() error { ran = true; return nil }); !errors.Is(err, store.ErrLockTimeout) {
		t.Fatalf("slot wait timeout should return ErrLockTimeout, got %v", err)
	}
	if ran {
		t.Fatal("callback ran despite lock slot timeout")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("slot wait timeout took too long: %v", elapsed)
	}
	close(hold)
	wg.Wait()

	// 释放槽位后可再次加锁。
	if err := db.WithLock(ctx, "after_release", 2, func() error { return nil }); err != nil {
		t.Fatalf("WithLock after slot release failed: %v", err)
	}

	// 多把不同锁并发：活跃数不超过上限，且回调内查询不会耗尽连接池。
	const workers = 24
	var active, maxActive int32
	startCh := make(chan struct{})
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		go func(i int) {
			<-startCh
			errs <- db.WithLock(ctx, fmt.Sprintf("burst_%d", i), 10, func() error {
				cur := atomic.AddInt32(&active, 1)
				for {
					prev := atomic.LoadInt32(&maxActive)
					if cur <= prev || atomic.CompareAndSwapInt32(&maxActive, prev, cur) {
						break
					}
				}
				time.Sleep(20 * time.Millisecond)
				_, err := db.Query("options").Where("option_key", "=", "login_max_fail").First(ctx, "option_value")
				atomic.AddInt32(&active, -1)
				return err
			})
		}(i)
	}
	close(startCh)
	for i := 0; i < workers; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("burst WithLock failed: %v", err)
		}
	}
	if maxActive > 8 {
		t.Fatalf("active WithLock count %d exceeded concurrency cap 8", maxActive)
	}
	if maxActive < 2 {
		t.Fatalf("expected concurrent locks to overlap, max active=%d", maxActive)
	}
}
