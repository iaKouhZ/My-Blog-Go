package app

import (
	"encoding/json"
	stdhtml "html"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func renderAdminPostEditForTest(t *testing.T, content, csrfToken string) (*httptest.ResponseRecorder, *reqState) {
	t.Helper()
	a := &App{cfg: configForTest()}
	req := httptest.NewRequest(http.MethodGet, "/admin/post/edit", nil)
	rec := httptest.NewRecorder()
	s := &reqState{
		app: a, w: rec, r: req, ctx: req.Context(),
		opts: map[string]string{}, cache: map[string]any{},
		sess:        &Session{CSRF: csrfToken},
		loaded:      true,
		user:        &User{ID: 1, Username: "admin", Nickname: "管理员", Role: "admin", Status: 1},
		adminAction: "post/edit",
	}
	a.renderAdmin(s, "编辑文章", "post_edit", map[string]any{
		"form": map[string]any{
			"id": uint64(0), "title": "测试标题", "slug": "", "content": content,
			"excerpt": "", "category_id": uint64(0), "cover": "", "status": "draft", "is_page": false,
		},
		"post": nil, "categories": []*Category{},
		"postAudit": false, "inNav": false, "submitted": false, "revision": "", "saveError": "",
	})
	return rec, s
}

func TestAdminRenderResponseHasStrictCSPAndNoInlineScripts(t *testing.T) {
	const token = "admin-csp-csrf-token-0123456789"
	content := `</script><script>alert("xss")</script>&"'`
	rec, s := renderAdminPostEditForTest(t, content, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin post_edit status=%d body=%s", rec.Code, rec.Body.String())
	}

	csp := rec.Header().Get("Content-Security-Policy")
	requiredDirectives := []string{
		"default-src 'self'",
		"script-src 'self'",
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data: https:",
		"font-src 'self' data:",
		"connect-src 'self'",
		"frame-ancestors 'self'",
		"base-uri 'self'",
		"form-action 'self'",
		"object-src 'none'",
	}
	for _, directive := range requiredDirectives {
		if !strings.Contains(csp, directive) {
			t.Errorf("admin CSP missing directive %q: %s", directive, csp)
		}
	}
	if csp != adminPageCSP {
		t.Errorf("admin CSP header=%q want %q", csp, adminPageCSP)
	}
	if strings.Contains(csp, "script-src 'self' 'unsafe-inline'") || strings.Contains(csp, "script-src 'unsafe-inline'") {
		t.Fatalf("admin CSP must not allow inline script execution: %s", csp)
	}

	body := rec.Body.String()
	if issue := adminTemplateInlineScriptIssue(body); issue != "" {
		t.Fatalf("rendered admin page still depends on %s", issue)
	}
	scriptTags := adminScriptTagPattern.FindAllStringSubmatch(body, -1)
	if len(scriptTags) == 0 {
		t.Fatal("expected external local scripts in rendered admin page")
	}
	for _, tag := range scriptTags {
		src, ok := adminAttrValue(tag[1], adminScriptSrcAttr)
		if !ok || strings.TrimSpace(src) == "" {
			t.Fatalf("rendered admin page contains inline executable script: %s", tag[0])
		}
	}
	if strings.Contains(body, "window.CB_EDITOR =") {
		t.Fatal("rendered admin page must not inline window.CB_EDITOR assignment")
	}

	matches := regexp.MustCompile(`data-editor-config="([^"]*)"`).FindStringSubmatch(body)
	if len(matches) != 2 {
		t.Fatalf("missing data-editor-config attribute in post_edit page: %s", body)
	}
	var cfg map[string]string
	if err := json.Unmarshal([]byte(stdhtml.UnescapeString(matches[1])), &cfg); err != nil {
		t.Fatalf("data-editor-config is not valid escaped JSON: %v", err)
	}
	for _, key := range []string{"cdn", "lang", "icon", "emojiPath", "previewPath", "uploadUrl", "csrf", "failed"} {
		if strings.TrimSpace(cfg[key]) == "" {
			t.Errorf("editor config missing key %q: %#v", key, cfg)
		}
	}
	if cfg["lang"] != "zh_CN" {
		t.Errorf("editor config lang=%q want zh_CN", cfg["lang"])
	}
	if cfg["icon"] != "ant" {
		t.Errorf("editor config icon=%q want ant", cfg["icon"])
	}
	if _, ok := cfg["value"]; ok {
		t.Errorf("editor config must not carry redundant value key: %#v", cfg)
	}
	textareaRe := regexp.MustCompile(`(?s)<textarea name="content" id="contentArea"[^>]*>(.*?)</textarea>`)
	textarea := textareaRe.FindStringSubmatch(body)
	if len(textarea) != 2 {
		t.Fatal("post_edit missing content textarea")
	}
	if textarea[1] != stdhtml.EscapeString(content) {
		t.Errorf("content textarea=%q want escaped %q", textarea[1], stdhtml.EscapeString(content))
	}
	if cfg["csrf"] != token {
		t.Errorf("editor config csrf=%q want %q", cfg["csrf"], token)
	}
	if cfg["uploadUrl"] != s.app.adminURL("upload/image") {
		t.Errorf("editor config uploadUrl=%q want %q", cfg["uploadUrl"], s.app.adminURL("upload/image"))
	}
	if strings.Contains(matches[1], "</script>") {
		t.Fatal("data-editor-config contains unescaped script close tag")
	}

	// Vditor 工具栏图标：ant.js 必须以同源外部脚本预载并保留 id=vditorIconScript，
	// 让 Vditor 跳过同步 XHR + 内联 script.text 注入，严格 CSP 下仍能渲染 SVG symbol。
	iconTagRe := regexp.MustCompile(`(?is)<script\b([^>]*\bid="vditorIconScript"[^>]*)>\s*</script>`)
	iconTag := iconTagRe.FindStringSubmatch(body)
	if len(iconTag) != 2 {
		t.Fatalf("post_edit missing external ant.js preload with id=vditorIconScript: %s", body)
	}
	iconSrc, ok := adminAttrValue(iconTag[1], adminScriptSrcAttr)
	if !ok || !strings.Contains(iconSrc, "/assets/vendor/vditor/dist/js/icons/ant.js") {
		t.Fatalf("vditorIconScript src=%q want local ant.js", iconSrc)
	}
	if wantSrc := s.app.assetURL("vendor/vditor/dist/js/icons/ant.js"); iconSrc != wantSrc {
		t.Errorf("vditorIconScript src=%q want %q", iconSrc, wantSrc)
	}
	iconPos := strings.Index(body, `id="vditorIconScript"`)
	indexPos := strings.Index(body, `/assets/vendor/vditor/dist/index.min.js`)
	if iconPos < 0 || indexPos < 0 || iconPos > indexPos {
		t.Fatalf("ant.js preload must precede Vditor index.min.js (icon=%d index=%d)", iconPos, indexPos)
	}
	if _, err := os.Stat(filepath.Join("..", "..", "assets", "vendor", "vditor", "dist", "js", "icons", "ant.js")); err != nil {
		t.Fatalf("local ant.js asset missing: %v", err)
	}
}

func TestAdminJSReadsEditorConfigDataAttribute(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "web", "themes", "admin-default", "assets", "admin.js"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	for _, needle := range []string{"host.dataset.editorConfig", "JSON.parse", "window.CB_EDITOR = cfg", `icon: cfg.icon || "ant"`} {
		if !strings.Contains(script, needle) {
			t.Errorf("admin.js missing %q", needle)
		}
	}
}

func writeAdminThemeValidationFixture(t *testing.T, layout, page string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "templates", "pages"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "templates", "layout.html"), []byte(layout), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "templates", "pages", "index.html"), []byte(page), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAdminThemeValidationRejectsInlineExecutableScripts(t *testing.T) {
	layout := `{{define "layout"}}{{csrfField}}{{passwordConfirmDialog}}{{adminSecurityHead}}{{adminSecurityFoot}}{{template "content" .}}{{end}}`
	a := &App{cfg: configForTest()}

	if err := a.validateAdminTheme(filepath.Join("..", "..", "web", "themes", "admin-default")); err != nil {
		t.Fatalf("default admin theme must remain valid: %v", err)
	}

	cases := []struct {
		name    string
		layout  string
		page    string
		wantErr bool
	}{
		{
			name:   "external script allowed",
			layout: layout,
			page:   `{{define "content"}}<script src="/themes/admin-default/assets/admin.js"></script>{{end}}`,
		},
		{
			name:   "non-executable JSON data block allowed",
			layout: layout,
			page:   `{{define "content"}}<script type="application/json">{"a":1}</script>{{end}}`,
		},
		{
			name:    "inline layout script rejected",
			layout:  `{{define "layout"}}{{csrfField}}{{passwordConfirmDialog}}{{adminSecurityHead}}{{adminSecurityFoot}}<script>window.CB_EDITOR={};</script>{{template "content" .}}{{end}}`,
			page:    `{{define "content"}}{{end}}`,
			wantErr: true,
		},
		{
			name:    "inline page script rejected",
			layout:  layout,
			page:    `{{define "content"}}<script>var x=1;</script>{{end}}`,
			wantErr: true,
		},
		{
			name:    "empty script src rejected",
			layout:  layout,
			page:    `{{define "content"}}<script src="">var x=1;</script>{{end}}`,
			wantErr: true,
		},
		{
			name:    "inline event handler rejected",
			layout:  layout,
			page:    `{{define "content"}}<button type="button" onclick="run()">x</button>{{end}}`,
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeAdminThemeValidationFixture(t, tc.layout, tc.page)
			err := a.validateAdminTheme(dir)
			if tc.wantErr && err == nil {
				t.Fatal("expected admin theme validation to reject inline executable script")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
		})
	}
}
