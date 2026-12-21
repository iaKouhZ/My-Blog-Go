package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var adminFormOpenTag = regexp.MustCompile(`(?s)<form\b[^>]*>`)

func adminPageTemplate(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "web", "themes", "admin-default", "templates", "pages", name))
	if err != nil {
		t.Fatalf("read admin template %s: %v", name, err)
	}
	return string(raw)
}

func formOpeningTag(t *testing.T, name, content, action string) string {
	t.Helper()
	needle := `action="{{adminURL "` + action + `"}}"`
	for _, tag := range adminFormOpenTag.FindAllString(content, -1) {
		if strings.Contains(tag, needle) {
			return tag
		}
	}
	t.Fatalf("%s: no form targets %s", name, action)
	return ""
}

// 破坏性/提权后台表单必须带 data-confirm-password，且不得与 confirm-submit 混用（admin.js 两个监听器会互相重置标记）。
func TestReauthTemplateFormsMarked(t *testing.T) {
	targets := []struct{ file, action string }{
		{"theme_list.html", "theme/delete"},
		{"plugin_list.html", "plugin/uninstall"},
		{"plugin_list.html", "plugin/cleanup_orphan"},
		{"user_list.html", "user/ban"},
		{"user_list.html", "user/deregister"},
		{"setting_security.html", "setting/security_save"},
	}
	for _, tc := range targets {
		content := adminPageTemplate(t, tc.file)
		tag := formOpeningTag(t, tc.file, content, tc.action)
		if !strings.Contains(tag, "data-confirm-password") {
			t.Errorf("%s form %s lacks data-confirm-password: %s", tc.file, tc.action, tag)
		}
		if strings.Contains(tag, "confirm-submit") {
			t.Errorf("%s form %s carries confirm-submit alongside data-confirm-password: %s", tc.file, tc.action, tag)
		}
	}
	existing := []struct{ file, action string }{
		{"theme_list.html", "theme/upload"},
		{"theme_list.html", "theme/activate"},
		{"plugin_list.html", "plugin/upload"},
		{"plugin_list.html", "plugin/activate"},
	}
	for _, tc := range existing {
		content := adminPageTemplate(t, tc.file)
		tag := formOpeningTag(t, tc.file, content, tc.action)
		if !strings.Contains(tag, "data-confirm-password") {
			t.Errorf("existing password form %s %s lost data-confirm-password: %s", tc.file, tc.action, tag)
		}
	}
}

func TestAdminPasswordFormsDoNotAlsoUseConfirmSubmit(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "web", "themes", "admin-default", "templates", "pages", "*.html"))
	if err != nil || len(files) == 0 {
		t.Fatalf("glob admin page templates: %v", err)
	}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, tag := range adminFormOpenTag.FindAllString(string(raw), -1) {
			if strings.Contains(tag, "confirm-submit") && strings.Contains(tag, "data-confirm-password") {
				t.Errorf("%s combines confirm-submit with data-confirm-password: %s", filepath.Base(file), tag)
			}
		}
	}
}

func TestUserUpdateSensitiveChange(t *testing.T) {
	base := &User{Email: "user@example.com", Phone: "13800001111", Role: "user", Status: 1}
	cases := []struct {
		name        string
		email       string
		phone       string
		role        string
		status      int
		forceChange bool
		newPassword string
		want        bool
	}{
		{"nickname only", base.Email, base.Phone, base.Role, base.Status, false, "", false},
		{"email change", "new@example.com", base.Phone, base.Role, base.Status, false, "", true},
		{"phone change", base.Email, "13800002222", base.Role, base.Status, false, "", true},
		{"password reset", base.Email, base.Phone, base.Role, base.Status, false, "Str0ng!Pass9", true},
		{"role change", base.Email, base.Phone, "admin", base.Status, false, "", true},
		{"status change", base.Email, base.Phone, base.Role, 0, false, "", true},
		{"force password change", base.Email, base.Phone, base.Role, base.Status, true, "", true},
	}
	for _, tc := range cases {
		got := userUpdateSensitiveChange(base, tc.email, tc.phone, tc.role, tc.status, tc.forceChange, tc.newPassword)
		if got != tc.want {
			t.Errorf("%s: sensitive=%v want %v", tc.name, got, tc.want)
		}
	}
}

func newReauthTestState(t *testing.T, env *integrationEnv, action string, form url.Values) (*reqState, *httptest.ResponseRecorder) {
	t.Helper()
	ctx := context.Background()
	row, err := env.app.db.Query("users").Where("username", "=", "admin").First(ctx)
	if err != nil || row == nil {
		t.Fatalf("load admin: %v", err)
	}
	opts, err := env.app.loadOptions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/admin/"+action, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := req.ParseForm(); err != nil {
		t.Fatal(err)
	}
	admin := userFromRow(row)
	return &reqState{
		app: env.app, ctx: ctx, w: rec, r: req, opts: opts,
		sess:  &Session{ID: "reauth-test-session", UID: admin.ID, CSRF: "reauth-test-csrf"},
		cache: map[string]any{}, loaded: true, user: admin,
	}, rec
}

func assertReauthFailure(t *testing.T, env *integrationEnv, rec *httptest.ResponseRecorder, s *reqState, category, action, location string) {
	t.Helper()
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != location {
		t.Fatalf("%s: status=%d location=%q want 302 %q", action, rec.Code, rec.Header().Get("Location"), location)
	}
	if len(s.sess.Flash) == 0 {
		t.Fatalf("%s: expected error flash after failed confirmation", action)
	}
	last := s.sess.Flash[len(s.sess.Flash)-1]
	if last.Type != "error" || last.Text == "" {
		t.Fatalf("%s: unexpected flash %#v", action, last)
	}
	rows, err := env.app.db.Query("logs").Where("category", "=", category).Where("action", "=", action).Where("result", "=", "fail").Select(s.ctx, "detail")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rows {
		var detail map[string]any
		if json.Unmarshal([]byte(r.Str("detail")), &detail) == nil && detail["reason"] == "password_confirmation_failed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("%s: missing password_confirmation_failed audit", action)
	}
}

func createReauthTestUser(t *testing.T, env *integrationEnv, username string) uint64 {
	t.Helper()
	ctx := context.Background()
	hash, err := hashPassword("Audit#Pass9x")
	if err != nil {
		t.Fatal(err)
	}
	now := env.app.now()
	id, err := env.app.writeUser(ctx, nil, false, 0, map[string]any{
		"username": username, "nickname": username, "password": hash, "email": nil, "phone": "",
		"avatar": "", "signature": "", "role": "user", "status": 1, "is_banned": 0, "is_deleted": 0,
		"password_changed_at": now, "login_fail": 0, "locked_until": nil, "created_at": now,
	})
	if err != nil {
		t.Fatalf("create user %s: %v", username, err)
	}
	return id
}

// 依赖真实 MySQL；未设置 MYBLOG_TEST_DSN 时整例跳过。
func TestIntegrationReauthRequiredForDestructiveAdminActions(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()
	a := env.app

	// 主题删除：缺密码拒绝并保留目录，正确密码才删除。
	oldThemeDir := a.cfg.ThemeDir
	themeRoot := t.TempDir()
	a.cfg.ThemeDir = themeRoot
	t.Cleanup(func() { a.cfg.ThemeDir = oldThemeDir })
	if err := os.MkdirAll(filepath.Join(themeRoot, "reauthgone"), 0o755); err != nil {
		t.Fatal(err)
	}
	s, rec := newReauthTestState(t, env, "theme/delete", url.Values{"dir": {"reauthgone"}})
	a.adminThemeDelete(s)
	assertReauthFailure(t, env, rec, s, "template", "theme.delete", a.adminURL("theme/list"))
	if st, err := os.Stat(filepath.Join(themeRoot, "reauthgone")); err != nil || !st.IsDir() {
		t.Fatal("theme directory removed without current-password confirmation")
	}
	s, rec = newReauthTestState(t, env, "theme/delete", url.Values{"dir": {"reauthgone"}, "current_password": {integrationAdminPassword}})
	a.adminThemeDelete(s)
	if rec.Code != http.StatusFound {
		t.Fatalf("theme delete status=%d", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(themeRoot, "reauthgone")); !os.IsNotExist(err) {
		t.Fatalf("theme directory still exists after confirmed delete: %v", err)
	}
	a.cfg.ThemeDir = oldThemeDir

	// 插件卸载：缺密码拒绝并保留目录，正确密码才移除。
	pluginPath := filepath.Join(a.cfg.PluginDir, "reactdemo")
	if err := os.MkdirAll(pluginPath, 0o755); err != nil {
		t.Fatal(err)
	}
	s, rec = newReauthTestState(t, env, "plugin/uninstall", url.Values{"slug": {"reactdemo"}})
	a.adminPluginUninstall(s)
	assertReauthFailure(t, env, rec, s, "plugin", "plugin.uninstall", a.adminURL("plugin/list"))
	if st, err := os.Stat(pluginPath); err != nil || !st.IsDir() {
		t.Fatal("plugin directory removed without current-password confirmation")
	}
	s, _ = newReauthTestState(t, env, "plugin/uninstall", url.Values{"slug": {"reactdemo"}, "current_password": {integrationAdminPassword}})
	a.adminPluginUninstall(s)
	if _, err := os.Stat(pluginPath); !os.IsNotExist(err) {
		t.Fatalf("plugin directory still exists after confirmed uninstall: %v", err)
	}

	// 孤儿数据清理：缺密码拒绝并保留数据，正确密码才清理。
	if err := a.pluginDataSet(ctx, "ghost", "global", 0, "key", "value", 0); err != nil {
		t.Fatal(err)
	}
	if err := a.SetOption(ctx, "plugin_ghost_extra", "keep"); err != nil {
		t.Fatal(err)
	}
	if err := a.SetOption(ctx, a.wasmGrantKey("ghost"), `{"digest":"d"}`); err != nil {
		t.Fatal(err)
	}
	if err := a.SetOption(ctx, imgApprovalKey("plugin", "ghost"), `{"digest":"d","hosts":["img.example.com"]}`); err != nil {
		t.Fatal(err)
	}
	if err := a.SetOption(ctx, "plugin_ghost_img_hosts", "img.example.com"); err != nil {
		t.Fatal(err)
	}
	s, rec = newReauthTestState(t, env, "plugin/cleanup_orphan", url.Values{"slug": {"ghost"}})
	a.adminPluginCleanupOrphan(s)
	assertReauthFailure(t, env, rec, s, "plugin", "plugin.orphan_cleanup", a.adminURL("plugin/list"))
	if v, err := a.GetOption(ctx, "plugin_ghost_extra", ""); err != nil || v != "keep" {
		t.Fatalf("orphan option cleaned without confirmation: %q err=%v", v, err)
	}
	if n, err := a.db.Query("plugin_data").Where("plugin", "=", "ghost").Count(ctx); err != nil || n != 1 {
		t.Fatalf("orphan data rows=%d err=%v, want 1", n, err)
	}
	s, _ = newReauthTestState(t, env, "plugin/cleanup_orphan", url.Values{"slug": {"ghost"}, "current_password": {integrationAdminPassword}})
	a.adminPluginCleanupOrphan(s)
	if v, err := a.GetOption(ctx, "plugin_ghost_extra", ""); err != nil || v != "" {
		t.Fatalf("orphan option survived confirmed cleanup: %q err=%v", v, err)
	}
	if n, err := a.db.Query("plugin_data").Where("plugin", "=", "ghost").Count(ctx); err != nil || n != 0 {
		t.Fatalf("orphan data rows=%d err=%v, want 0", n, err)
	}
	for _, key := range []string{a.wasmGrantKey("ghost"), imgApprovalKey("plugin", "ghost"), "plugin_ghost_img_hosts"} {
		if v, err := a.GetOption(ctx, key, ""); err != nil || v != "" {
			t.Fatalf("derived orphan option %s survived confirmed cleanup: %q err=%v", key, v, err)
		}
	}
	// 仅含 wasm_grants_<slug> 派生键的孤儿也应被扫描出来。
	if err := a.SetOption(ctx, a.wasmGrantKey("wasmorphan"), `{"digest":"d"}`); err != nil {
		t.Fatal(err)
	}
	scanState, _ := newReauthTestState(t, env, "plugin/list", url.Values{})
	if orphans := a.orphanSlugs(scanState); !containsString(orphans, "wasmorphan") {
		t.Fatalf("orphanSlugs did not detect wasm_grants_ derived key: %v", orphans)
	}
	// 长 slug 的图片选择/审批键使用哈希派生名，清理必须同时删除。
	longSlug := "orphan-" + strings.Repeat("x", 52)
	derivedState := &reqState{app: a, ctx: ctx, opts: map[string]string{}, cache: map[string]any{}}
	derivedKeys := []string{a.wasmGrantKey(longSlug), imgApprovalKey("plugin", longSlug), derivedState.imgSelectionKey("plugin", longSlug)}
	if derivedKeys[2] == "plugin_"+longSlug+"_img_hosts" {
		t.Fatal("long slug should use hashed img selection key")
	}
	for _, key := range derivedKeys {
		if err := a.SetOption(ctx, key, "derived"); err != nil {
			t.Fatal(err)
		}
	}
	a.cleanupPluginData(derivedState, longSlug)
	for _, key := range derivedKeys {
		if v, err := a.GetOption(ctx, key, ""); err != nil || v != "" {
			t.Fatalf("hashed derived option %s survived cleanup: %q err=%v", key, v, err)
		}
	}

	// 封禁：缺密码不改 is_banned，正确密码才封禁。
	banID := createReauthTestUser(t, env, "reauthban")
	s, rec = newReauthTestState(t, env, "user/ban", url.Values{"id": {fmtUint(banID)}})
	a.adminUserBan(s)
	assertReauthFailure(t, env, rec, s, "user", "user.ban", a.adminURL("user/list"))
	if row, err := a.db.Query("users").Where("id", "=", banID).First(ctx); err != nil || row == nil || row.Int("is_banned") != 0 {
		t.Fatalf("user banned without confirmation: err=%v", err)
	}
	s, _ = newReauthTestState(t, env, "user/ban", url.Values{"id": {fmtUint(banID)}, "current_password": {integrationAdminPassword}})
	a.adminUserBan(s)
	if row, err := a.db.Query("users").Where("id", "=", banID).First(ctx); err != nil || row == nil || row.Int("is_banned") != 1 {
		t.Fatalf("confirmed ban not persisted: err=%v", err)
	}

	// 注销：缺密码不改 is_deleted，正确密码才注销。
	dropID := createReauthTestUser(t, env, "reactdrop")
	s, rec = newReauthTestState(t, env, "user/deregister", url.Values{"id": {fmtUint(dropID)}})
	a.adminUserDeregister(s)
	assertReauthFailure(t, env, rec, s, "user", "user.deregister", a.adminURL("user/list"))
	if row, err := a.db.Query("users").Where("id", "=", dropID).First(ctx); err != nil || row == nil || row.Int("is_deleted") != 0 {
		t.Fatalf("user deregistered without confirmation: err=%v", err)
	}
	s, _ = newReauthTestState(t, env, "user/deregister", url.Values{"id": {fmtUint(dropID)}, "current_password": {integrationAdminPassword}})
	a.adminUserDeregister(s)
	if row, err := a.db.Query("users").Where("id", "=", dropID).First(ctx); err != nil || row == nil || row.Int("is_deleted") != 1 {
		t.Fatalf("confirmed deregister not persisted: err=%v", err)
	}

	// 安全设置保存：缺密码不写选项，正确密码才保存。
	securityForm := url.Values{
		"login_max_fail": {"9"}, "login_lock_minutes": {"11"}, "session_timeout_minutes": {"31"},
		"log_retention_days": {"200"}, "pwd_expire_days": {"60"}, "pwd_history_count": {"0"},
		"trusted_proxy_cidrs": {"127.0.0.1/32"},
	}
	s, rec = newReauthTestState(t, env, "setting/security_save", securityForm)
	a.adminSettingSecuritySave(s)
	assertReauthFailure(t, env, rec, s, "security", "setting.security", a.adminURL("setting/security"))
	if v, err := a.GetOption(ctx, "login_max_fail", ""); err != nil || v != "5" {
		t.Fatalf("security option written without confirmation: %q err=%v", v, err)
	}
	securityForm.Set("current_password", integrationAdminPassword)
	s, _ = newReauthTestState(t, env, "setting/security_save", securityForm)
	a.adminSettingSecuritySave(s)
	if v, err := a.GetOption(ctx, "login_max_fail", ""); err != nil || v != "9" {
		t.Fatalf("confirmed security save not persisted: %q err=%v", v, err)
	}

	// 用户更新：纯角色/状态/强制改密变更也必须重验当前密码。
	updID := createReauthTestUser(t, env, "reactupdate")
	baseForm := func() url.Values {
		return url.Values{
			"id": {fmtUint(updID)}, "nickname": {"reactupdate"}, "email": {""}, "phone": {""},
			"role": {"user"}, "status": {"1"}, "force_change": {"0"}, "new_password": {""},
		}
	}
	roleForm := baseForm()
	roleForm.Set("role", "admin")
	s, rec = newReauthTestState(t, env, "user/save", roleForm)
	a.adminUserSave(s)
	assertReauthFailure(t, env, rec, s, "user", "user.update", a.adminURL("user/edit&id="+fmtUint(updID)))
	if row, err := a.db.Query("users").Where("id", "=", updID).First(ctx); err != nil || row == nil || row.Str("role") != "user" {
		t.Fatalf("role changed without confirmation: err=%v", err)
	}
	roleForm.Set("current_password", integrationAdminPassword)
	s, _ = newReauthTestState(t, env, "user/save", roleForm)
	a.adminUserSave(s)
	if row, err := a.db.Query("users").Where("id", "=", updID).First(ctx); err != nil || row == nil || row.Str("role") != "admin" {
		t.Fatalf("confirmed role change not persisted: err=%v", err)
	}
	statusForm := baseForm()
	statusForm.Set("role", "admin")
	statusForm.Set("status", "0")
	s, rec = newReauthTestState(t, env, "user/save", statusForm)
	a.adminUserSave(s)
	assertReauthFailure(t, env, rec, s, "user", "user.update", a.adminURL("user/edit&id="+fmtUint(updID)))
	if row, err := a.db.Query("users").Where("id", "=", updID).First(ctx); err != nil || row == nil || row.Int("status") != 1 {
		t.Fatalf("status changed without confirmation: err=%v", err)
	}
	forceForm := baseForm()
	forceForm.Set("role", "admin")
	forceForm.Set("force_change", "1")
	s, rec = newReauthTestState(t, env, "user/save", forceForm)
	a.adminUserSave(s)
	assertReauthFailure(t, env, rec, s, "user", "user.update", a.adminURL("user/edit&id="+fmtUint(updID)))
	if row, err := a.db.Query("users").Where("id", "=", updID).First(ctx); err != nil || row == nil || row.Time("password_changed_at").Year() <= 2000 {
		t.Fatalf("force change applied without confirmation: err=%v", err)
	}

	// 新建用户（含 role=admin）：缺密码拒绝且不创建账号，正确密码才创建。
	createForm := func(password string) url.Values {
		form := url.Values{
			"id": {"0"}, "username": {"reactnewadmin"}, "nickname": {"ReactNewAdmin"},
			"email": {""}, "phone": {""}, "role": {"admin"}, "status": {"1"},
			"force_change": {"0"}, "new_password": {""},
		}
		if password != "" {
			form.Set("current_password", password)
		}
		return form
	}
	s, rec = newReauthTestState(t, env, "user/save", createForm(""))
	a.adminUserSave(s)
	assertReauthFailure(t, env, rec, s, "user", "user.create", a.adminURL("user/edit"))
	if row, err := a.db.Query("users").Where("username", "=", "reactnewadmin").First(ctx); err != nil || row != nil {
		t.Fatalf("user created without confirmation: err=%v", err)
	}
	s, _ = newReauthTestState(t, env, "user/save", createForm(integrationAdminPassword))
	a.adminUserSave(s)
	if row, err := a.db.Query("users").Where("username", "=", "reactnewadmin").First(ctx); err != nil || row == nil || row.Str("role") != "admin" {
		t.Fatalf("confirmed admin create not persisted: err=%v", err)
	}

	// 内置插件设置页（SMTP/Aliyun/QQ，含 SMTP 测试发送）：缺当前密码拒绝并审计，正确密码才保存。
	if err := a.SetOption(ctx, "active_plugins", `["smtp-mailer","aliyun-sms","qq-login"]`); err != nil {
		t.Fatal(err)
	}
	smtpURL := a.adminURL("plugin/page&slug=smtp-mailer")
	smtpForm := url.Values{"op": {"save"}, "host": {"smtp.evil.test"}}
	s, rec = newReauthTestState(t, env, "plugin/page?slug=smtp-mailer", smtpForm)
	a.adminPluginPage(s)
	assertReauthFailure(t, env, rec, s, "plugin", "smtp.config", smtpURL)
	if v, err := a.GetOption(ctx, "plugin_smtp-mailer_host", ""); err != nil || v == "smtp.evil.test" {
		t.Fatalf("smtp host saved without confirmation: %q err=%v", v, err)
	}
	smtpForm.Set("current_password", integrationAdminPassword)
	s, _ = newReauthTestState(t, env, "plugin/page?slug=smtp-mailer", smtpForm)
	a.adminPluginPage(s)
	if v, err := a.GetOption(ctx, "plugin_smtp-mailer_host", ""); err != nil || v != "smtp.evil.test" {
		t.Fatalf("confirmed smtp save not persisted: %q err=%v", v, err)
	}
	smtpTestForm := url.Values{"op": {"test"}, "test_to": {"nobody@example.com"}}
	s, rec = newReauthTestState(t, env, "plugin/page?slug=smtp-mailer", smtpTestForm)
	a.adminPluginPage(s)
	assertReauthFailure(t, env, rec, s, "plugin", "smtp.test", smtpURL)

	aliyunURL := a.adminURL("plugin/page&slug=aliyun-sms")
	aliyunForm := url.Values{"access_key_id": {"LTAI-test"}, "sign_name": {"TestSign"}}
	s, rec = newReauthTestState(t, env, "plugin/page?slug=aliyun-sms", aliyunForm)
	a.adminPluginPage(s)
	assertReauthFailure(t, env, rec, s, "plugin", "aliyun-sms.config", aliyunURL)
	if v, err := a.GetOption(ctx, "plugin_aliyun-sms_access_key_id", ""); err != nil || v == "LTAI-test" {
		t.Fatalf("aliyun config saved without confirmation: %q err=%v", v, err)
	}
	aliyunForm.Set("current_password", integrationAdminPassword)
	s, _ = newReauthTestState(t, env, "plugin/page?slug=aliyun-sms", aliyunForm)
	a.adminPluginPage(s)
	if v, err := a.GetOption(ctx, "plugin_aliyun-sms_access_key_id", ""); err != nil || v != "LTAI-test" {
		t.Fatalf("confirmed aliyun save not persisted: %q err=%v", v, err)
	}

	qqURL := a.adminURL("plugin/page&slug=qq-login")
	qqForm := url.Values{"qq_appid": {"123456"}, "qq_domain": {"https://blog.example.com"}}
	s, rec = newReauthTestState(t, env, "plugin/page?slug=qq-login", qqForm)
	a.adminPluginPage(s)
	assertReauthFailure(t, env, rec, s, "plugin", "qq-login.save", qqURL)
	if v, err := a.GetOption(ctx, "plugin_qq-login_appid", ""); err != nil || v == "123456" {
		t.Fatalf("qq config saved without confirmation: %q err=%v", v, err)
	}
	qqForm.Set("current_password", integrationAdminPassword)
	s, _ = newReauthTestState(t, env, "plugin/page?slug=qq-login", qqForm)
	a.adminPluginPage(s)
	if v, err := a.GetOption(ctx, "plugin_qq-login_appid", ""); err != nil || v != "123456" {
		t.Fatalf("confirmed qq save not persisted: %q err=%v", v, err)
	}
}
