package app

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func zipFixtureDirectory(t *testing.T, root string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("fixture contains non-regular entry %s", path)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		header := &zip.FileHeader{Name: filepath.ToSlash(rel), Method: zip.Deflate}
		header.SetMode(0o644)
		w, err := zw.CreateHeader(header)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		_, err = w.Write(raw)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func integrationLoginAdmin(t *testing.T, client *testClient) {
	t.Helper()
	token := client.csrf("/login")
	resp, _ := client.post("/login", url.Values{"_csrf": {token}, "account": {"admin"}, "password": {integrationAdminPassword}})
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/admin" {
		t.Fatalf("admin login status=%d location=%s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func multipartAdminPost(t *testing.T, client *testClient, path string, fields map[string]string, fileField, fileName string, data []byte) (*http.Response, string) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	part, err := mw.CreateFormFile(fileField, fileName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, client.base+path, &body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := client.client.Do(req)
	if err != nil {
		t.Fatalf("POST multipart %s: %v", path, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, string(raw)
}

func copyThemeFixture(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, raw, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestIntegrationPhase2SignedWasmInstallActivateAndUninstall 走真实管理员 HTTP：上传已签名零能力 Wasm 示例、验签展示、一键启用并卸载清理。
func TestIntegrationPhase2SignedWasmInstallActivateAndUninstall(t *testing.T) {
	env := newIntegrationEnv(t)
	a := env.app
	ctx := context.Background()
	server := httptest.NewServer(a)
	defer server.Close()
	admin := newTestClient(t, server.URL)
	integrationLoginAdmin(t, admin)
	const slug = "hello-world-wasm"
	_, page := admin.get("/admin/plugin/list")
	token := csrfInputPattern.FindStringSubmatch(page)[1]
	root, _ := filepath.Abs(filepath.Join("..", ".."))
	pluginSrc := filepath.Join(root, "plugins", slug)
	resp, _ := multipartAdminPost(t, admin, "/admin/plugin/upload", map[string]string{"_csrf": token, "current_password": integrationAdminPassword}, "plugin_zip", slug+".zip", zipFixtureDirectory(t, pluginSrc))
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("signed plugin upload status=%d body=%s", resp.StatusCode, resp.Header.Get("Location"))
	}
	installedDir := filepath.Join(a.cfg.PluginDir, slug)
	if !fileExists(filepath.Join(installedDir, "package.sig")) {
		_, page = admin.get("/admin/plugin/list")
		t.Fatalf("signed %s was not installed; page excerpt=%s", slug, page[:min(len(page), 1200)])
	}
	state := a.inspectPackageSignature("plugin", slug, installedDir, true)
	if !state.Valid || state.Reason != "" {
		t.Fatalf("installed signature not valid: %#v", state)
	}
	_, page = admin.get("/admin/plugin/list")
	if !strings.Contains(page, "Ed25519 有效") || !strings.Contains(page, shortKeyID(state.KeyID)) {
		t.Fatal("plugin list does not expose verified signed state/key id")
	}
	section := regexp.MustCompile(`(?s)name="slug" value="` + slug + `">.*?</form>`).FindString(page)
	if section == "" {
		t.Fatalf("activation form not found; page excerpt=%s", page[:min(len(page), 2500)])
	}
	for _, capabilityField := range []string{"cap_storage", "cap_clock", "cap_http_hosts", "cap_ext_hosts"} {
		if strings.Contains(section, capabilityField) {
			t.Fatalf("zero-capability plugin form must not request %s", capabilityField)
		}
	}
	if !strings.Contains(section, `name="img_confirm" value="1"`) || strings.Contains(section, `type="checkbox" name="img_confirm"`) || !strings.Contains(section, "一键授权并启用") {
		t.Fatal("plugin activation form must use hidden confirmation and expose one-click authorize+enable button")
	}
	token = csrfInputPattern.FindStringSubmatch(page)[1]
	activation := regexp.MustCompile(`(?s)name="slug" value="` + slug + `">.*?name="img_token" value="([^"]+)".*?name="cap_token" value="([^"]+)".*?name="img_confirm"`).FindStringSubmatch(page)
	if len(activation) != 3 {
		t.Fatalf("activation token fields not found in plugin page (len=%d)", len(activation))
	}
	form := url.Values{
		"_csrf": {token}, "current_password": {integrationAdminPassword}, "slug": {slug},
		"img_token": {activation[1]}, "cap_token": {activation[2]}, "img_confirm": {"1"},
	}
	resp, _ = admin.post("/admin/plugin/activate", form)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("plugin activation status=%d", resp.StatusCode)
	}
	if !containsString(a.activePlugins(ctx), slug) {
		_, body := admin.get("/admin/plugin/list")
		t.Fatalf("%s activation failed; page excerpt=%s", slug, body[:min(len(body), 2500)])
	}
	manifest, _, err := a.readWasmManifest(slug)
	if err != nil {
		t.Fatalf("read installed manifest: %v", err)
	}
	if manifest.Capabilities.Storage || manifest.Capabilities.Clock || len(manifest.Capabilities.HTTPFetch) != 0 || len(manifest.Capabilities.ExtMedia) != 0 {
		t.Fatalf("hello-world-wasm manifest unexpectedly declares capabilities: %#v", manifest.Capabilities)
	}
	_, page = admin.get("/admin/plugin/list")
	token = csrfInputPattern.FindStringSubmatch(page)[1]
	resp, _ = admin.post("/admin/plugin/uninstall", url.Values{"_csrf": {token}, "current_password": {integrationAdminPassword}, "slug": {slug}})
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("plugin uninstall status=%d", resp.StatusCode)
	}
	if a.pluginExists(slug) || fileExists(installedDir) {
		t.Fatalf("uninstalled plugin directory still exists: %s", installedDir)
	}
	if containsString(a.activePlugins(ctx), slug) {
		t.Fatal("uninstalled plugin still active")
	}
}

// TestIntegrationPhase2SignatureGateAndSignedRenderer 验证未签名 Wasm 拒绝、关闭开关后兼容放行，以及 Wasm 渲染器成功/篡改后回退。
func TestIntegrationPhase2SignatureGateAndSignedRenderer(t *testing.T) {
	env := newIntegrationEnv(t)
	a := env.app
	ctx := context.Background()
	server := httptest.NewServer(a)
	defer server.Close()
	admin := newTestClient(t, server.URL)
	integrationLoginAdmin(t, admin)
	root, _ := filepath.Abs(filepath.Join("..", ".."))
	unsigned := filepath.Join(root, "plugins", "hello-world-wasm")
	// 取源码目录的两个核心文件构造 unsigned 包，避免改动已签名目录。
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	for _, name := range []string{"plugin.json", "plugin.wasm"} {
		raw, err := os.ReadFile(filepath.Join(unsigned, name))
		if err != nil {
			t.Fatal(err)
		}
		w, _ := zw.Create(name)
		_, _ = w.Write(raw)
	}
	_ = zw.Close()
	_, page := admin.get("/admin/plugin/list")
	token := csrfInputPattern.FindStringSubmatch(page)[1]
	resp, _ := multipartAdminPost(t, admin, "/admin/plugin/upload", map[string]string{"_csrf": token, "current_password": integrationAdminPassword}, "plugin_zip", "hello-world-wasm.zip", zipBuf.Bytes())
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("unsigned upload response status=%d", resp.StatusCode)
	}
	if a.pluginExists("hello-world-wasm") {
		t.Fatal("unsigned Wasm plugin installed while require_signed_packages=1")
	}
	_, page = admin.get("/admin/plugin/list")
	if !strings.Contains(page, "扩展包签名校验失败") {
		t.Fatal("unsigned upload rejection feedback missing from admin page")
	}
	if err := a.SetOption(ctx, "require_signed_packages", "0"); err != nil {
		t.Fatal(err)
	}
	_, page = admin.get("/admin/plugin/list")
	token = csrfInputPattern.FindStringSubmatch(page)[1]
	resp, _ = multipartAdminPost(t, admin, "/admin/plugin/upload", map[string]string{"_csrf": token, "current_password": integrationAdminPassword}, "plugin_zip", "hello-world-wasm.zip", zipBuf.Bytes())
	if resp.StatusCode != http.StatusFound || !a.pluginExists("hello-world-wasm") {
		t.Fatalf("unsigned plugin should install when admin explicitly disables requirement status=%d", resp.StatusCode)
	}
	// 无签名在非强制模式放行，但伪造未知签名仍必须拒绝安装。
	if err := os.WriteFile(filepath.Join(a.cfg.PluginDir, "hello-world-wasm", "package.sig"), []byte(`{"alg":"ed25519","key_id":"`+strings.Repeat("a", 64)+`","digest":"`+strings.Repeat("b", 64)+`","signature":"`+strings.Repeat("c", 64)+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.loadRuntimePlugin(ctx, "hello-world-wasm"); err == nil || !strings.Contains(err.Error(), "untrusted_key") {
		t.Fatalf("tampered signature must not load even when optional, err=%v", err)
	}

	// 独立 App 使用可篡改的主题临时副本；共享同一测试数据库和已初始化管理员。
	themes := t.TempDir()
	for _, name := range []string{"default", "admin-default", "wasm-demo"} {
		copyThemeFixture(t, filepath.Join(root, "web", "themes", name), filepath.Join(themes, name))
	}
	cfg2 := env.cfg
	cfg2.ThemeDir = themes
	a2, err := New(ctx, cfg2)
	if err != nil {
		t.Fatalf("app.New copied theme dir: %v", err)
	}
	defer a2.Close()
	server2 := httptest.NewServer(a2)
	defer server2.Close()
	admin2 := newTestClient(t, server2.URL)
	integrationLoginAdmin(t, admin2)
	// 先保存一篇包含标题/强调的 Markdown 文章。
	_, page = admin2.get("/admin/post/edit")
	token = csrfInputPattern.FindStringSubmatch(page)[1]
	resp, _ = admin2.post("/admin/post/save", url.Values{"_csrf": {token}, "id": {"0"}, "revision": {""}, "title": {"Wasm 渲染器验收"}, "slug": {"wasm-renderer-demo"}, "category_id": {"1"}, "status": {"published"}, "content": {"# Wasm 标题\n\n正文 **粗体** 与 `code`"}, "excerpt": {""}, "cover": {""}, "editor_ajax": {"0"}})
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("save renderer post status=%d", resp.StatusCode)
	}
	_, themesPage := admin2.get("/admin/theme/list")
	token = csrfInputPattern.FindStringSubmatch(themesPage)[1]
	themeForm := regexp.MustCompile(`(?s)name="dir" value="wasm-demo">.*?name="img_token" value="([^"]+)"`).FindStringSubmatch(themesPage)
	if len(themeForm) != 2 {
		t.Fatal("wasm-demo theme activation form/token not found")
	}
	resp, _ = admin2.post("/admin/theme/activate", url.Values{"_csrf": {token}, "current_password": {integrationAdminPassword}, "dir": {"wasm-demo"}, "img_token": {themeForm[1]}, "img_hosts_text": {""}, "img_confirm": {"1"}})
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("theme activate status=%d", resp.StatusCode)
	}
	if got, _ := a2.GetOption(ctx, "active_theme", ""); got != "wasm-demo" {
		_, body := admin2.get("/admin/theme/list")
		t.Fatalf("signed Wasm theme was not activated: %q page=%s", got, body[:min(len(body), 1500)])
	}
	anon2 := newTestClient(t, server2.URL)
	resp, article := anon2.get("/post/wasm-renderer-demo.html")
	if resp.StatusCode != http.StatusOK || !strings.Contains(article, `class="wasm-renderer-output"`) || !strings.Contains(article, "<h1>Wasm 标题</h1>") || !strings.Contains(article, "<strong>粗体</strong>") || !strings.Contains(article, "<code>code</code>") {
		t.Fatalf("signed Wasm renderer did not render article status=%d bodylen=%d", resp.StatusCode, len(article))
	}
	// 篡改已签名主题包任一文件后，下一次渲染必须校验失败并回退内建 goldmark，输出不再含扩展包裹层。
	tampered := filepath.Join(themes, "wasm-demo", "assets", "style.css")
	f, err := os.OpenFile(tampered, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("\n/* tampered after signing */\n")
	_ = f.Close()
	resp, article = anon2.get("/post/wasm-renderer-demo.html")
	if resp.StatusCode != http.StatusOK || strings.Contains(article, `class="wasm-renderer-output"`) || !strings.Contains(article, "<h1>Wasm 标题</h1>") || !strings.Contains(article, "<strong>粗体</strong>") {
		t.Fatalf("tampered renderer theme did not fall back to built-in goldmark status=%d", resp.StatusCode)
	}
	logs, err := a2.db.Query("logs").Where("category", "=", "template").Where("action", "=", "renderer.unconfirmed").Select(ctx, "result", "detail")
	if err != nil || len(logs) == 0 {
		t.Fatalf("expected renderer.unconfirmed signature audit, err=%v logs=%d", err, len(logs))
	}
	found := false
	for _, row := range logs {
		if strings.Contains(row.Str("detail"), "signature_digest_mismatch") {
			found = true
		}
	}
	if !found {
		t.Fatalf("renderer signature audit missing digest_mismatch reason: %#v", logs)
	}
}

func shortKeyID(id string) string {
	if len(id) > 16 {
		return id[:16]
	}
	return id
}
