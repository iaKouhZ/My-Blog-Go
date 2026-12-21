package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myblog/internal/hook"
	"myblog/internal/wasm"
)

func pluginTestApp(t *testing.T, themeDir, pluginDir string) *App {
	t.Helper()
	cfg := configForTest()
	if themeDir != "" {
		cfg.ThemeDir = themeDir
	}
	if pluginDir != "" {
		cfg.PluginDir = pluginDir
	}
	a := &App{
		cfg:            cfg,
		builtinModules: map[string]builtinModule{},
		extRuntimes:    map[string]func(){},
		loc:            time.Local,
	}
	a.bus = hook.NewBus(hook.WithDefaultTimeout(500 * time.Millisecond))
	return a
}

func pluginTestRequest(t *testing.T, a *App, method, target string, overrides map[string]string) (*reqState, *httptest.ResponseRecorder) {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	rec := httptest.NewRecorder()
	opts := map[string]string{
		"site_name": "测试站点", "active_theme": "default", "rewrite_enabled": "1",
		"img_ext_hosts": "[]", "active_plugins": "[]",
	}
	for k, v := range overrides {
		opts[k] = v
	}
	s := &reqState{
		app: a, w: rec, r: req, ctx: context.Background(), opts: opts,
		cache: map[string]any{}, sess: &Session{},
	}
	return s, rec
}

func writePluginTestTheme(t *testing.T, root, slug string, files map[string]string) {
	t.Helper()
	dir := filepath.Join(root, slug)
	if err := os.MkdirAll(filepath.Join(dir, "templates"), 0o755); err != nil {
		t.Fatal(err)
	}
	meta := fmt.Sprintf(`{"slug":%q,"name":%q,"version":"1.0.0","type":"front","contract":"front-1"}`, slug, slug)
	if err := os.WriteFile(filepath.Join(dir, "theme.json"), []byte(meta), 0o600); err != nil {
		t.Fatal(err)
	}
	for rel, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func registerSidebarSanitizedOutput(t *testing.T, a *App, owner, rawHTML string, deadlines *[]time.Time) {
	t.Helper()
	if err := a.bus.OnOwned(owner, "front_sidebar", 10, hook.FailOpen, func(ctx context.Context, args ...any) (any, error) {
		if deadlines != nil {
			if deadline, ok := ctx.Deadline(); ok {
				*deadlines = append(*deadlines, deadline)
			} else {
				*deadlines = append(*deadlines, time.Time{})
			}
		}
		s := stateFromContext(ctx)
		if s == nil {
			return nil, errors.New("request state missing")
		}
		appendHookOutput(ctx, owner, s.sanitizeDynamicHTML(rawHTML))
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
}

func registerSidebarOutput(t *testing.T, a *App, owner, htmlOut string, errOut error, deadlines *[]time.Time) {
	t.Helper()
	if err := a.bus.OnOwned(owner, "front_sidebar", 10, hook.FailOpen, func(ctx context.Context, args ...any) (any, error) {
		if deadlines != nil {
			if deadline, ok := ctx.Deadline(); ok {
				*deadlines = append(*deadlines, deadline)
			} else {
				*deadlines = append(*deadlines, time.Time{})
			}
		}
		appendHookOutput(ctx, owner, htmlOut)
		return nil, errOut
	}); err != nil {
		t.Fatal(err)
	}
}

func writeBangumiWallPluginFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "bangumi-wall")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{
  "slug": "bangumi-wall",
  "name": "Bangumi Wall",
  "version": "1.0.0",
  "hooks": ["front_sidebar"],
  "capabilities": {
    "storage": true,
    "clock": true,
    "http_fetch": ["api.bilibili.com"],
    "ext_media": ["i0.hdslb.com", "i1.hdslb.com", "i2.hdslb.com"]
  },
  "default_options": {"title": "追番封面墙"}
}`
	if err := os.WriteFile(filepath.Join(dir, "plugin.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plugin.wasm"), []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

func bangumiGrantRecordJSON(t *testing.T, pluginDir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(pluginDir, "bangumi-wall", "plugin.json"))
	if err != nil {
		t.Fatal(err)
	}
	m, digest, err := wasm.ParseManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := wasm.NormalizeGrant(m, wasm.Grant{
		Storage: m.Capabilities.Storage, Clock: m.Capabilities.Clock,
		HTTPFetch: m.Capabilities.HTTPFetch, ExtMedia: m.Capabilities.ExtMedia,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawRecord, err := json.Marshal(wasmGrantRecord{Digest: digest, Grant: grant})
	if err != nil {
		t.Fatal(err)
	}
	return string(rawRecord)
}

func TestBangumiPageRenderingCSPAndDeadline(t *testing.T) {
	root := filepath.Join("..", "..")
	pluginDir := writeBangumiWallPluginFixture(t)
	themeDir := filepath.Join(root, "web", "themes")
	a := pluginTestApp(t, themeDir, pluginDir)
	var deadlines []time.Time
	registerSidebarSanitizedOutput(t, a, "bangumi-wall",
		`<div class="bangumi-wall" data-owned="1"><h2>我的追番</h2><img src="https://i0.hdslb.com/a.jpg" alt="封面"><img src="https://evil.example/x.png" alt="坏封面"><script>alert(1)</script><a href="javascript:alert(2)">bad</a></div>`,
		&deadlines)
	registerSidebarOutput(t, a, "other-plugin", `<div class="other-plugin">OTHER_SIDEBAR_OUTPUT</div>`, nil, nil)
	overrides := map[string]string{
		"active_plugins":           `["bangumi-wall"]`,
		"wasm_grants_bangumi-wall": bangumiGrantRecordJSON(t, pluginDir),
	}
	s, rec := pluginTestRequest(t, a, http.MethodGet, "/bangumi", overrides)
	a.dispatch(s)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("/bangumi status=%d body=%s", rec.Code, body)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "img-src 'self' data: https://i0.hdslb.com", "script-src 'self'", "object-src 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP missing %q: %q", want, csp)
		}
	}
	for _, want := range []string{
		`data-plugin="bangumi-wall"`, `<h1 class="article-title">追番封面墙</h1>`,
		`class="bangumi-wall"`, `src="https://i0.hdslb.com/a.jpg"`, `referrerpolicy="no-referrer"`,
		`class="site-wrapper"`, `id="sidebar"`, `class="site-footer"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("plugin page body missing %q", want)
		}
	}
	for _, bad := range []string{"<script>alert", "evil.example/x.png", "javascript:alert"} {
		if strings.Contains(body, bad) {
			t.Errorf("plugin page leaked forbidden content %q", bad)
		}
	}
	if strings.Contains(body, "OTHER_SIDEBAR_OUTPUT") {
		t.Fatalf("/bangumi 不应渲染其它插件的 front_sidebar 输出: %q", body)
	}
	if len(deadlines) != 1 {
		t.Fatalf("/bangumi 应只触发一次归属 front_sidebar，实际 %d 次", len(deadlines))
	}
	if deadlines[0].IsZero() || time.Until(deadlines[0]) < time.Second {
		t.Fatalf("/bangumi front_sidebar 未获得网络展示期限: %v", deadlines[0])
	}
	// 普通前台页面（含首页）的侧栏仍执行通用 front_sidebar，并保留其它插件输出与网络期限。
	deadlines = nil
	sHome, recHome := pluginTestRequest(t, a, http.MethodGet, "/", overrides)
	a.handleNotFound(sHome)
	home := recHome.Body.String()
	if recHome.Code != http.StatusNotFound || !strings.Contains(home, `class="bangumi-wall"`) || !strings.Contains(home, "OTHER_SIDEBAR_OUTPUT") {
		t.Fatalf("普通页面侧栏 front_sidebar 行为异常: status=%d body=%q", recHome.Code, home)
	}
	if len(deadlines) != 1 || deadlines[0].IsZero() || time.Until(deadlines[0]) < time.Second {
		t.Fatalf("首页侧栏 front_sidebar 期限异常: %v", deadlines)
	}
}

func TestPluginPageSanitizesRawOwnedOutput(t *testing.T) {
	pluginDir := writeBangumiWallPluginFixture(t)
	themes := t.TempDir()
	writePluginTestTheme(t, themes, "default", map[string]string{
		"templates/plugin_page.html": `{{.pluginHtml}}`,
	})
	a := pluginTestApp(t, themes, pluginDir)
	registerSidebarOutput(t, a, "bangumi-wall",
		`<div class="bangumi-wall"><img src="https://i0.hdslb.com/a.jpg" alt="封面"><img src="https://evil.example/x.png" alt="坏封面"><script>alert(1)</script></div>`,
		nil, nil)
	opts := map[string]string{
		"active_theme": "default", "active_plugins": `["bangumi-wall"]`,
		"wasm_grants_bangumi-wall": bangumiGrantRecordJSON(t, pluginDir),
	}
	s, rec := pluginTestRequest(t, a, http.MethodGet, "/bangumi", opts)
	a.dispatch(s)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", rec.Code, body)
	}
	if !strings.Contains(body, `class="bangumi-wall"`) || !strings.Contains(body, `src="https://i0.hdslb.com/a.jpg"`) || !strings.Contains(body, `referrerpolicy="no-referrer"`) {
		t.Fatalf("sanitized allowed content missing: %q", body)
	}
	if strings.Contains(body, "<script>alert") || strings.Contains(body, "evil.example/x.png") {
		t.Fatalf("raw output not sanitized: %q", body)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "img-src 'self' data: https://i0.hdslb.com") || !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("CSP header mismatch: %q", csp)
	}
}

func TestBangumiRouteOwnerFilterAndMissingConditions(t *testing.T) {
	pluginDir := writeBangumiWallPluginFixture(t)
	themeDir := t.TempDir()
	writePluginTestTheme(t, themeDir, "probe", map[string]string{
		"templates/index.html":       "PROBE_INDEX_SHOULD_NOT_RENDER",
		"templates/404.html":         "PROBE_NOT_FOUND",
		"templates/plugin_page.html": "PLUGIN {{.pluginTitle}}|{{.pluginSlug}}|{{.pluginHtml}}",
	})
	a := pluginTestApp(t, themeDir, pluginDir)
	registerSidebarOutput(t, a, "bangumi-wall", `<div class="bangumi-wall">OWNED_OUTPUT</div>`, nil, nil)
	registerSidebarOutput(t, a, "other-plugin", `<div class="other-plugin">OTHER_OUTPUT</div>`, nil, nil)
	opts := map[string]string{"active_theme": "probe", "active_plugins": `["bangumi-wall"]`}
	s, rec := pluginTestRequest(t, a, http.MethodGet, "/bangumi", opts)
	a.dispatch(s)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("/bangumi status=%d body=%s", rec.Code, body)
	}
	if !strings.Contains(body, "PLUGIN 追番封面墙|bangumi-wall|") || !strings.Contains(body, "OWNED_OUTPUT") {
		t.Fatalf("plugin page content missing: %q", body)
	}
	if strings.Contains(body, "OTHER_OUTPUT") || strings.Contains(body, "PROBE_INDEX_SHOULD_NOT_RENDER") {
		t.Fatalf("owner filter/fallback failed: %q", body)
	}

	// 禁用插件时返回 404。
	disabledApp := pluginTestApp(t, themeDir, pluginDir)
	disabledOpts := map[string]string{"active_theme": "probe", "active_plugins": `[]`}
	s, rec = pluginTestRequest(t, disabledApp, http.MethodGet, "/bangumi", disabledOpts)
	disabledApp.dispatch(s)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "PROBE_NOT_FOUND") {
		t.Fatalf("disabled /bangumi status=%d body=%q", rec.Code, rec.Body.String())
	}

	// 插件目录缺失（已启用清单里残留 slug）时同样 404。
	missingDirApp := pluginTestApp(t, themeDir, t.TempDir())
	s, rec = pluginTestRequest(t, missingDirApp, http.MethodGet, "/bangumi", opts)
	missingDirApp.dispatch(s)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing plugin dir /bangumi status=%d", rec.Code)
	}

	// 只允许 GET/HEAD。
	s, rec = pluginTestRequest(t, a, http.MethodPost, "/bangumi", opts)
	a.dispatch(s)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST /bangumi status=%d Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
}

func TestPluginPageThemeFallback(t *testing.T) {
	pluginDir := writeBangumiWallPluginFixture(t)
	t.Run("custom theme missing plugin_page falls back to default plugin_page", func(t *testing.T) {
		themes := t.TempDir()
		writePluginTestTheme(t, themes, "default", map[string]string{
			"templates/plugin_page.html": `DEFAULT_PLUGIN_PAGE title={{.pluginTitle}} slug={{.pluginSlug}} html={{.pluginHtml}}`,
		})
		writePluginTestTheme(t, themes, "custom", map[string]string{
			"templates/index.html": "CUSTOM_INDEX_SHOULD_NOT_RENDER",
		})
		a := pluginTestApp(t, themes, pluginDir)
		registerSidebarOutput(t, a, "bangumi-wall", `<div class="fallback-ok">FALLBACK_OK</div>`, nil, nil)
		opts := map[string]string{"active_theme": "custom", "active_plugins": `["bangumi-wall"]`}
		s, rec := pluginTestRequest(t, a, http.MethodGet, "/bangumi", opts)
		a.dispatch(s)
		body := rec.Body.String()
		if rec.Code != http.StatusOK {
			t.Fatalf("fallback status=%d body=%q", rec.Code, body)
		}
		if !strings.Contains(body, "DEFAULT_PLUGIN_PAGE") || !strings.Contains(body, "slug=bangumi-wall") || !strings.Contains(body, "FALLBACK_OK") {
			t.Fatalf("custom theme 未回退默认 plugin_page: %q", body)
		}
		if strings.Contains(body, "CUSTOM_INDEX_SHOULD_NOT_RENDER") {
			t.Fatalf("缺失 plugin_page 静默退成 index: %q", body)
		}
	})
	t.Run("default theme missing plugin_page returns 500 instead of index", func(t *testing.T) {
		themes := t.TempDir()
		writePluginTestTheme(t, themes, "default", map[string]string{
			"templates/index.html": "DEFAULT_INDEX_ONLY",
		})
		a := pluginTestApp(t, themes, pluginDir)
		registerSidebarOutput(t, a, "bangumi-wall", `<div>ok</div>`, nil, nil)
		opts := map[string]string{"active_theme": "default", "active_plugins": `["bangumi-wall"]`}
		s, rec := pluginTestRequest(t, a, http.MethodGet, "/bangumi", opts)
		a.dispatch(s)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("default missing plugin_page status=%d", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "DEFAULT_INDEX_ONLY") {
			t.Fatalf("default 缺失 plugin_page 不应退成 index: %q", rec.Body.String())
		}
	})
}

func TestPluginPageEmptyOrFailedHookOutputFailOpen(t *testing.T) {
	pluginDir := writeBangumiWallPluginFixture(t)
	themes := t.TempDir()
	writePluginTestTheme(t, themes, "default", map[string]string{
		"templates/plugin_page.html": `TITLE={{.pluginTitle}} {{if .pluginHtml}}{{.pluginHtml}}{{else}}UNAVAILABLE_PROMPT{{end}}`,
	})
	opts := map[string]string{"active_theme": "default", "active_plugins": `["bangumi-wall"]`}

	a := pluginTestApp(t, themes, pluginDir)
	registerSidebarOutput(t, a, "bangumi-wall", "", nil, nil)
	s, rec := pluginTestRequest(t, a, http.MethodGet, "/bangumi", opts)
	a.dispatch(s)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "UNAVAILABLE_PROMPT") {
		t.Fatalf("空输出 fail-open 失败: status=%d body=%q", rec.Code, rec.Body.String())
	}

	failing := pluginTestApp(t, themes, pluginDir)
	registerSidebarOutput(t, failing, "bangumi-wall", "", errors.New("hook exploded"), nil)
	s, rec = pluginTestRequest(t, failing, http.MethodGet, "/bangumi", opts)
	failing.dispatch(s)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "UNAVAILABLE_PROMPT") {
		t.Fatalf("钩子失败 fail-open 失败: status=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestSignedWasmDemoUsesDefaultPluginPageFallback(t *testing.T) {
	root := filepath.Join("..", "..")
	pluginDir := writeBangumiWallPluginFixture(t)
	themeDir := filepath.Join(root, "web", "themes")
	if _, err := os.Stat(filepath.Join(themeDir, "wasm-demo", "templates", "plugin_page.html")); !os.IsNotExist(err) {
		t.Fatalf("已签名 wasm-demo 不得新增 plugin_page.html: %v", err)
	}
	a := pluginTestApp(t, themeDir, pluginDir)
	var deadlines []time.Time
	registerSidebarSanitizedOutput(t, a, "bangumi-wall", `<div class="bangumi-wall">WASM_DEMO_FALLBACK</div>`, &deadlines)
	registerSidebarOutput(t, a, "other-plugin", `<div class="other-plugin">OTHER_SIDEBAR_OUTPUT</div>`, nil, nil)
	opts := map[string]string{
		"active_theme":             "wasm-demo",
		"active_plugins":           `["bangumi-wall"]`,
		"wasm_grants_bangumi-wall": bangumiGrantRecordJSON(t, pluginDir),
	}
	s, rec := pluginTestRequest(t, a, http.MethodGet, "/bangumi", opts)
	a.dispatch(s)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("wasm-demo fallback status=%d body=%q", rec.Code, body)
	}
	for _, want := range []string{`data-plugin="bangumi-wall"`, "WASM_DEMO_FALLBACK", `class="site-footer"`} {
		if !strings.Contains(body, want) {
			t.Errorf("wasm-demo fallback page missing %q", want)
		}
	}
	if strings.Contains(body, "OTHER_SIDEBAR_OUTPUT") {
		t.Fatalf("wasm-demo fallback /bangumi 不应渲染其它插件 front_sidebar: %q", body)
	}
	if len(deadlines) != 1 || deadlines[0].IsZero() || time.Until(deadlines[0]) < time.Second {
		t.Fatalf("wasm-demo fallback /bangumi 应只触发一次网络期限 front_sidebar: %v", deadlines)
	}
}

func TestPluginPageTemplatesInBundledThemes(t *testing.T) {
	root := filepath.Join("..", "..", "web", "themes")
	a := &App{cfg: configForTest()}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	s := &reqState{app: a, r: req, opts: map[string]string{}, cache: map[string]any{}, sess: &Session{}}
	packs, _ := loadLangPacks(filepath.Join(root, "default"))
	for _, code := range []string{"zh_CN", "en_US"} {
		if strings.TrimSpace(packs[code]["theme.common.plugin_unavailable"]) == "" {
			t.Errorf("default theme lang %s missing theme.common.plugin_unavailable", code)
		}
	}
	for _, name := range []string{"default", "wasm-demo"} {
		dir := filepath.Join(root, name)
		pack, err := s.loadThemePack(name)
		if err != nil {
			t.Fatalf("load theme %s: %v", name, err)
		}
		pluginPagePath := filepath.Join(dir, "templates", "plugin_page.html")
		raw, err := os.ReadFile(pluginPagePath)
		if name == "default" {
			if err != nil {
				t.Fatalf("default missing plugin_page.html: %v", err)
			}
			text := string(raw)
			for _, want := range []string{`{{template "header" .}}`, `{{template "footer" .}}`, `{{.pluginHtml}}`} {
				if !strings.Contains(text, want) {
					t.Errorf("default plugin_page.html missing %q", want)
				}
			}
			if issue := adminTemplateInlineScriptIssue(text); issue != "" {
				t.Errorf("default plugin_page.html uses disallowed %s", issue)
			}
			if _, err := template.New("plugin_page.html").Funcs(s.templateFuncs(pack)).Parse(text); err != nil {
				t.Errorf("default plugin_page.html parse: %v", err)
			}
		} else if !os.IsNotExist(err) {
			t.Errorf("已签名 %s 不得内置 plugin_page.html（依赖默认主题回退）: err=%v", name, err)
		}
		files, err := filepath.Glob(filepath.Join(dir, "templates", "*.html"))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := template.New(filepath.Base(file)).Funcs(s.templateFuncs(pack)).Parse(string(raw)); err != nil {
				t.Errorf("%s template parse %s: %v", name, file, err)
			}
		}
	}
}
