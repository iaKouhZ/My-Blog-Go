package app

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var adminStyleFormOpenPattern = regexp.MustCompile(`(?s)<form\b[^>]*>`)

func readAdminThemeFile(t *testing.T, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "web", "themes", "admin-default", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read admin theme %s: %v", rel, err)
	}
	return string(raw)
}

func assertAdminFormsConfirmPassword(t *testing.T, file string, actions ...string) {
	t.Helper()
	content := readAdminThemeFile(t, "templates/pages/"+file)
	for _, action := range actions {
		needle := `action="{{adminURL "` + action + `"}}`
		found := 0
		for _, tag := range adminStyleFormOpenPattern.FindAllString(content, -1) {
			if !strings.Contains(tag, needle) {
				continue
			}
			found++
			if !strings.Contains(tag, "data-confirm-password") {
				t.Errorf("%s form %s lacks data-confirm-password: %s", file, action, tag)
			}
			if strings.Contains(tag, "confirm-submit") {
				t.Errorf("%s form %s mixes confirm-submit with data-confirm-password: %s", file, action, tag)
			}
		}
		if found == 0 {
			t.Errorf("%s: no form targets %s", file, action)
		}
	}
}

// PHP 版后台视觉复刻关键标记：暖白宣纸变量、浏览器默认字体、layui-layout-admin 三栏、
// 侧栏底部明暗切换、html.darkmode 暗色变量与同源外部 head 启动脚本。
func TestAdminDefaultThemePHPVisualStyleAndDarkModeBootstrap(t *testing.T) {
	layout := readAdminThemeFile(t, "templates/layout.html")
	for _, marker := range []string{
		`class="layui-layout layui-layout-admin"`,
		`class="layui-header admin-header"`,
		`class="layui-side admin-side"`,
		`class="side-brand"`,
		`class="side-scroll"`,
		`class="layui-nav layui-nav-tree admin-nav-tree"`,
		`class="side-foot"`,
		`id="admin-darkmode-toggle"`,
		`class="admin-side-overlay"`,
		`class="admin-user-menu"`,
		`class="admin-footnote"`,
		`{{themeAsset "admin-init.js"}}`,
		`{{themeAsset "admin.css"}}`,
		`{{adminSecurityHead}}`,
		`{{adminSecurityFoot}}`,
		`{{passwordConfirmDialog}}`,
		`{{csrfField}}`,
	} {
		if !strings.Contains(layout, marker) {
			t.Errorf("layout.html missing PHP-style marker %q", marker)
		}
	}

	css := readAdminThemeFile(t, "assets/admin.css")
	for _, marker := range []string{
		"--bg-main: #F7F4ED",
		"--bg-side: #F0EDE5",
		"--bg-card: #FBFAF6",
		"--input-bg: #FFFFFF",
		"--border-color: #E0DBD0",
		"--text-primary: #2B2B2B",
		"--text-secondary: #6B6B6B",
		"--accent: #4A7C7E",
		"--accent-light: #6BAEA8",
		"--accent-dark: #3A5F5E",
		"--danger: #B4503C",
		"--success: #2F9E5F",
		"--warn: #C89628",
		"--font-mono",
		"html.darkmode",
		"--bg-main: #1A1A1A",
		"--bg-side: #161616",
		"--bg-card: #222222",
		"--input-bg: #2A2A2A",
		"--border-color: #333333",
		"--text-primary: #D4D0C8",
		"--text-secondary: #999999",
		"--accent: #6BAEA8",
		".layui-layout-admin .layui-header.admin-header",
		".layui-layout-admin .layui-side.admin-side",
		".admin-nav-tree",
		".darkmode-toggle",
		".kernel-password-dialog",
		".plugin-card",
		".theme-card",
		".layui-table",
		".pager",
		"@media (max-width: 860px)",
	} {
		if !strings.Contains(css, marker) {
			t.Errorf("admin.css missing PHP-style/theme marker %q", marker)
		}
	}
	// 默认后台使用浏览器默认字体，不得再残留衬线/宋体字体栈。
	for _, forbidden := range []string{"--font-serif", "--font-sans", "Noto Serif", "Songti SC", "STSong", "SimSun", "serif"} {
		if strings.Contains(css, forbidden) {
			t.Errorf("admin.css must use browser default fonts, found %q", forbidden)
		}
	}
	if !strings.Contains(css, "font-family: initial") {
		t.Error("admin.css must reset body font-family to browser default over Layui stack")
	}

	initJS := readAdminThemeFile(t, "assets/admin-init.js")
	for _, marker := range []string{"cb-darkmode", "localStorage", "prefers-color-scheme", `classList.add("darkmode")`} {
		if !strings.Contains(initJS, marker) {
			t.Errorf("admin-init.js missing dark-mode bootstrap marker %q", marker)
		}
	}
	if strings.Contains(initJS, "eval(") || strings.Contains(initJS, "document.write") || strings.Contains(initJS, "http://") || strings.Contains(initJS, "https://") {
		t.Error("admin-init.js must stay a small local dark-mode bootstrap without eval/external URLs")
	}

	adminJS := readAdminThemeFile(t, "assets/admin.js")
	for _, marker := range []string{
		"cb-darkmode",
		"localStorage",
		"prefers-color-scheme",
		`classList.toggle("darkmode"`,
		`icon: cfg.icon || "ant"`,
		"host.dataset.editorConfig",
		"JSON.parse",
		"window.CB_EDITOR = cfg",
		"form[data-confirm-password]",
		"data-kernel-password-injected",
		`name = "current_password"`,
		"admin-side-toggle",
		"admin-darkmode-toggle",
		"form[data-confirm]",
		"laydate.render",
	} {
		if !strings.Contains(adminJS, marker) {
			t.Errorf("admin.js missing interaction marker %q", marker)
		}
	}
	if strings.Contains(adminJS, "eval(") || strings.Contains(adminJS, "http://") || strings.Contains(adminJS, "https://") {
		t.Error("admin.js must not use eval or external URLs")
	}

	for _, rel := range []string{"assets/admin.css", "assets/admin.js", "assets/admin-init.js", "templates/layout.html"} {
		text := readAdminThemeFile(t, rel)
		if strings.Contains(text, "http://") || strings.Contains(text, "https://") {
			t.Errorf("%s must not reference runtime CDN/external URLs", rel)
		}
	}

	rawMeta, err := os.ReadFile(filepath.Join("..", "..", "web", "themes", "admin-default", "theme.json"))
	if err != nil {
		t.Fatal(err)
	}
	var meta map[string]any
	if err := json.Unmarshal(rawMeta, &meta); err != nil {
		t.Fatalf("theme.json invalid: %v", err)
	}
	if meta["contract"] != "admin-5" {
		t.Errorf("admin-default contract=%v want admin-5", meta["contract"])
	}
}

// 所有后台模板：仅同源外部脚本、无内联可执行脚本、无 on* 内联事件、无 javascript: 链接。
func TestAdminDefaultTemplatesOnlyExternalLocalScriptsAndNoInlineHandlers(t *testing.T) {
	root := filepath.Join("..", "..", "web", "themes", "admin-default", "templates")
	checked := 0
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".html") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(raw)
		checked++
		if issue := adminTemplateInlineScriptIssue(text); issue != "" {
			t.Errorf("%s depends on %s (CSP script-src 'self' blocks it)", path, issue)
		}
		if regexp.MustCompile(`(?i)href\s*=\s*["']\s*javascript:`).MatchString(text) {
			t.Errorf("%s uses javascript: href", path)
		}
		for _, match := range adminScriptTagPattern.FindAllStringSubmatch(text, -1) {
			attrs := match[1]
			if src, ok := adminAttrValue(attrs, adminScriptSrcAttr); ok && strings.TrimSpace(src) != "" {
				if strings.Contains(src, "http://") || strings.Contains(src, "https://") || strings.HasPrefix(strings.TrimSpace(src), "//") {
					t.Errorf("%s loads external script src=%q", path, src)
				}
				lowerSrc := strings.ToLower(src)
				if !strings.Contains(lowerSrc, "asset") && !strings.HasPrefix(src, "/assets/") && !strings.HasPrefix(src, "/themes/") {
					t.Errorf("%s script src=%q is not a local asset/themeAsset reference", path, src)
				}
				continue
			}
			typ, _ := adminAttrValue(attrs, adminScriptTypeAttr)
			switch strings.ToLower(strings.TrimSpace(typ)) {
			case "application/json", "application/ld+json", "text/template", "text/plain":
				continue
			}
			t.Errorf("%s contains inline executable script tag: %s", path, match[0])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked == 0 {
		t.Fatal("no admin templates were checked")
	}

	views := []string{
		"dashboard", "post_list", "post_edit", "comment_list", "category_list",
		"user_list", "user_edit", "setting_site", "setting_security", "setting_nav",
		"theme_list", "theme_setting", "plugin_list", "plugin_page", "log_list",
		"profile", "profile_password",
	}
	for _, view := range views {
		page := readAdminThemeFile(t, "templates/pages/"+view+".html")
		if !strings.Contains(page, `{{define "content"}}`) {
			t.Errorf("%s.html missing content template definition", view)
		}
		if !strings.Contains(page, `class="page-head"`) && !strings.Contains(page, `class="card`) {
			t.Errorf("%s.html missing PHP-style page-head/card layout marker", view)
		}
	}

	a := &App{cfg: configForTest()}
	if err := a.validateAdminTheme(filepath.Join(root, "..")); err != nil {
		t.Fatalf("default admin theme must pass integrity validation: %v", err)
	}
}

// 内核密码弹窗、插件一键授权预填、日志导出等既有 Go 功能标记不得在视觉复刻中丢失。
func TestAdminDefaultThemePreservesPasswordDialogAndPluginAuthorization(t *testing.T) {
	layout := readAdminThemeFile(t, "templates/layout.html")
	for _, marker := range []string{"{{csrfField}}", "{{passwordConfirmDialog}}", "{{adminSecurityHead}}", "{{adminSecurityFoot}}"} {
		if !strings.Contains(layout, marker) {
			t.Errorf("layout.html lost kernel security component %s", marker)
		}
	}

	rec, _ := renderAdminPostEditForTest(t, "正文 <script>alert(1)</script>", "style-test-csrf-token-0123456789")
	if rec.Code != http.StatusOK {
		t.Fatalf("admin post_edit status=%d", rec.Code)
	}
	body := rec.Body.String()
	for _, marker := range []string{
		`id="kernel-password-dialog"`,
		`data-kernel-password-form`,
		`data-kernel-password-cancel`,
		`name="current_password"`,
		`class="kernel-dialog-card"`,
		`aria-modal="true"`,
	} {
		if !strings.Contains(body, marker) {
			t.Errorf("rendered admin page lost kernel password dialog marker %q", marker)
		}
	}

	assertAdminFormsConfirmPassword(t, "post_edit.html", "post/save")
	assertAdminFormsConfirmPassword(t, "log_list.html", "log/export")
	assertAdminFormsConfirmPassword(t, "profile.html", "profile/save")
	assertAdminFormsConfirmPassword(t, "user_edit.html", "user/save")
	assertAdminFormsConfirmPassword(t, "setting_security.html", "setting/security_save")
	assertAdminFormsConfirmPassword(t, "user_list.html", "user/ban", "user/deregister")
	assertAdminFormsConfirmPassword(t, "theme_list.html", "theme/upload", "theme/activate", "theme/delete")
	assertAdminFormsConfirmPassword(t, "plugin_list.html", "plugin/upload", "plugin/activate", "plugin/uninstall", "plugin/cleanup_orphan")

	plugin := readAdminThemeFile(t, "templates/pages/plugin_list.html")
	for _, marker := range []string{
		`name="img_hosts_text"`,
		`name="cap_http_hosts"`,
		`name="cap_ext_hosts"`,
		`name="cap_storage"`,
		`name="cap_clock"`,
		`name="img_token"`,
		`name="cap_token"`,
		`name="img_confirm" value="1"`,
		`layui-textarea`,
		`plugin/activate`,
		`plugin/cleanup_orphan`,
	} {
		if !strings.Contains(plugin, marker) {
			t.Errorf("plugin_list.html lost one-click authorization marker %q", marker)
		}
	}
	if strings.Count(plugin, `name="img_confirm" value="1"`) < 2 {
		t.Errorf("plugin_list.html must keep hidden img_confirm=1 fields in both activation branches")
	}
	if strings.Contains(plugin, `type="checkbox" name="img_confirm"`) {
		t.Error("plugin_list.html must not reintroduce visible img_confirm checkbox")
	}
}

// 全部 17 个后台视图必须能用 PHP 风格模板正常渲染，且输出不含内联可执行脚本。
func TestAdminDefaultThemeAllViewsRenderPHPStyleTemplates(t *testing.T) {
	a := &App{cfg: configForTest(), loc: time.Local}
	req := httptest.NewRequest(http.MethodGet, "/admin/dashboard", nil)
	now := time.Now()
	user := &User{ID: 1, Username: "admin", Nickname: "管理员", Email: "admin@example.com", Phone: "13800001111", Role: "admin", Status: 1}
	s := &reqState{
		app: a, r: req, ctx: req.Context(),
		opts: map[string]string{}, cache: map[string]any{},
		sess:   &Session{CSRF: "style-smoke-csrf-token", Extra: map[string]string{}},
		loaded: true, user: user,
	}
	viewData := map[string]map[string]any{
		"dashboard": {
			"stats":      map[string]int64{"posts": 2, "published": 1, "pendingPosts": 1, "comments": 3, "pendingComments": 1, "users": 4},
			"recentLogs": []*LogEntry{{ID: 1, UserID: 1, Role: "admin", Category: "auth", Action: "login", Result: "success", Detail: "", IP: "127.0.0.1", CreatedAt: now}},
		},
		"post_list": {
			"posts":  []*Post{{ID: 1, Title: "标题", Status: "published", Views: 2, UpdatedAt: now, Author: user, Category: &Category{Name: "分类"}}},
			"status": "all", "type": "all", "page": 1, "totalPages": 1, "total": 1,
		},
		"post_edit": {
			"form": map[string]any{"id": uint64(0), "title": "标题", "slug": "", "content": "正文", "excerpt": "", "category_id": uint64(0), "cover": "", "status": "draft", "is_page": false, "comments_closed": false},
			"post": nil, "categories": []*Category{{ID: 1, Name: "分类"}}, "postAudit": false, "inNav": false, "submitted": false, "revision": "", "saveError": "",
		},
		"comment_list": {
			"comments": []*Comment{{ID: 1, PostID: 1, Content: "评论", Status: "published", CreatedAt: now, Author: user, PostTitle: "标题"}},
			"status":   "all", "page": 1, "totalPages": 1, "total": 1, "fAuthor": "", "fPostId": uint64(0), "fFrom": "", "fTo": "",
		},
		"category_list": {
			"categories": []*Category{{ID: 1, Name: "分类", Slug: "cat", Description: "描述", Sort: 1, Count: 2}},
			"editForm":   map[string]any{"id": uint64(0), "name": "", "slug": "", "description": "", "sort": 0},
		},
		"user_list": {
			"users": []*User{user}, "page": 1, "totalPages": 1, "total": 1, "rootId": uint64(1),
		},
		"user_edit": {
			"user": nil, "form": map[string]any{"id": uint64(0), "username": "", "nickname": "", "email": "", "phone": "", "role": "user", "status": 1}, "isRoot": false,
		},
		"setting_site": {
			"langList": map[string]string{"zh_CN": "中文"},
			"opts": map[string]string{
				"site_name": "站点", "site_motto": "", "site_description": "", "site_keywords": "",
				"posts_per_page": "10", "timezone": "Asia/Shanghai", "admin_locale": "zh_CN",
				"post_audit": "0", "comment_audit": "0", "comments_closed": "0", "rewrite_enabled": "1", "register_disabled": "0",
			},
		},
		"setting_security": {
			"mediaApproval": map[string]map[string]imgApprovalInfo{
				"plugin": {"demo": {Valid: true, Hosts: []string{"img.example.com"}, Selected: []string{"img.example.com"}, Token: "tok", Digest: "d", Approved: false}},
				"theme":  {"default": {Valid: true, Hosts: []string{"img.example.com"}, Selected: []string{"img.example.com"}, Token: "tok2", Digest: "d2", Approved: true}},
			},
			"opts": map[string]string{
				"login_max_fail": "5", "login_lock_minutes": "10", "session_timeout_minutes": "30",
				"log_retention_days": "180", "pwd_expire_days": "90", "pwd_history_count": "0",
				"pwd_expire_enabled": "0", "ip_header_enabled": "0", "require_signed_packages": "1",
				"debug": "0", "ip_header_name": "X-Forwarded-For",
			},
			"configuredHosts": []string{"img.example.com"}, "configuredHostsText": "img.example.com",
			"trustedProxyCIDRs": "", "trustedKeys": []string{"abc"},
		},
		"setting_nav": {
			"rows": []navFlatRow{{Index: 0, Title: "首页", URL: "/", Parent: -1}}, "total": 1,
		},
		"theme_list": {
			"themes":        []themeListing{{Dir: "default", Name: "Default", Version: "1.0.0", Type: "front"}},
			"mediaApproval": map[string]imgApprovalInfo{}, "active": "default", "activeAdmin": "admin-default", "uploadLimitMB": archiveMaxBytes >> 20,
		},
		"theme_setting": {
			"dir": "default", "name": "Default",
			"schema": []themeSettingField{
				{Key: "first_letter", Label: "首字下沉", Type: "checkbox", Hint: "h", Default: "1", MaxLength: 10},
				{Key: "layout", Label: "布局", Type: "select", Hint: "", Default: "wide", Options: []themeSettingOption{{Value: "wide", Label: "宽屏"}}},
				{Key: "notice", Label: "公告", Type: "textarea", Hint: "", Default: "", MaxLength: 500},
			},
			"settings": map[string]string{}, "values": map[string]string{"first_letter": "1", "layout": "wide", "notice": ""},
		},
		"plugin_list": {
			"plugins":       []pluginListing{{Slug: "hello", Name: "Hello", Description: "d", Version: "1.0.0", Runtime: "L2", Active: false}},
			"mediaApproval": map[string]imgApprovalInfo{"hello": {Valid: true, Hosts: []string{"img.example.com"}, Selected: []string{"img.example.com"}, Token: "tok", Digest: "d", Approved: false}},
			"wasmGrants":    map[string]wasmGrantInfo{}, "signatures": map[string]packageSignatureState{},
			"signatureRequired": true, "orphans": []string{"orphan"}, "uploadLimitMB": archiveMaxBytes >> 20,
		},
		"plugin_page": {
			"contentHtml": `<div class="card"><h2>设置</h2><p>插件页面</p></div>`, "slug": "hello",
		},
		"log_list": {
			"logs": []*LogEntry{{ID: 1, UserID: 1, Role: "admin", Category: "auth", Action: "login", Result: "success", Detail: "{}", IP: "127.0.0.1", CreatedAt: now}},
			"page": 1, "totalPages": 1, "total": 1, "categories": []string{"all", "auth"}, "fCategory": "all", "fResult": "all", "fKeyword": "", "fFrom": "", "fTo": "",
		},
		"profile":          {"user": user, "emailEnabled": false, "smsEnabled": false},
		"profile_password": {"expired": false},
	}
	if len(viewData) != 17 {
		t.Fatalf("expected 17 admin views, got %d", len(viewData))
	}
	for view, data := range viewData {
		data["pageTitle"] = view
		out, err := a.executeAdminTheme(s, "admin-default", view, data)
		if err != nil {
			t.Errorf("render %s: %v", view, err)
			continue
		}
		htmlText := string(out)
		if issue := adminTemplateInlineScriptIssue(htmlText); issue != "" {
			t.Errorf("rendered %s depends on %s", view, issue)
		}
		for _, marker := range []string{`class="layui-layout layui-layout-admin"`, `admin-init.js`, `admin.css`, `admin.js`, `kernel-password-dialog`} {
			if !strings.Contains(htmlText, marker) {
				t.Errorf("rendered %s missing shell/security marker %q", view, marker)
			}
		}
	}
}
