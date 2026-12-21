package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"myblog/internal/hook"
	"myblog/internal/signature"
)

const (
	release2026KeyID = "899f5e64e440a6adbfe62b36b4f2afb0308e38d548a53b5df2c2710efb936124"
	release2027KeyID = "710c3b1220e0e11687814fa82437871addaf12bd4d8abc981c3f1aceccb165a9"
)

var (
	pluginAssetCSSTag = regexp.MustCompile(`<link rel="stylesheet" href="([^"]+)">`)
	pluginAssetJSTag  = regexp.MustCompile(`<script src="([^"]+)" defer></script>`)
	pluginAssetVer    = regexp.MustCompile(`\?v=\d+$`)
)

func writePluginAssetTestPlugin(t *testing.T, root, slug string, files map[string]string) string {
	t.Helper()
	dir := filepath.Join(root, slug)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{"slug":"` + slug + `","name":"` + slug + `","version":"1.0.0","hooks":[]}`
	if err := os.WriteFile(filepath.Join(dir, "plugin.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.lua"), []byte("return {}\n"), 0o600); err != nil {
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
	return dir
}

func pluginAssetURLs(t *testing.T, re *regexp.Regexp, htmlOut string) []string {
	t.Helper()
	matches := re.FindAllStringSubmatch(htmlOut, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if !pluginAssetVer.MatchString(m[1]) {
			t.Errorf("plugin asset URL missing cache-busting version: %q", m[1])
		}
		out = append(out, strings.SplitN(m[1], "?", 2)[0])
	}
	return out
}

func TestPluginAssetsInjectionOrderingAndFiltering(t *testing.T) {
	pluginDir := t.TempDir()
	writePluginAssetTestPlugin(t, pluginDir, "alpha", map[string]string{
		"assets/two.css": "a{}",
		"assets/one.js":  "console.log(1);",
	})
	zetaDir := writePluginAssetTestPlugin(t, pluginDir, "zeta", map[string]string{
		"assets/b.css":         "b{}",
		"assets/a.css":         "a{}",
		"assets/sub/x.css":     "x{}",
		"assets/app.js":        "app();",
		"assets/sub/inner.js":  "inner();",
		"assets/.hidden.css":   "hidden{}",
		"assets/.git/evil.css": "hidden-dir{}",
		"assets/notes.txt":     "not-an-asset",
		"assets/readme.md":     "not-an-asset",
		"assets/bad name.css":  "space-is-rejected{}",
	})
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "evil.js"), []byte("evil();"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "evil.js"), filepath.Join(zetaDir, "assets", "link.js")); err != nil {
		t.Logf("symlink not available on this platform, skipping symlink asset assertion: %v", err)
	} else if err := os.Symlink(outside, filepath.Join(zetaDir, "assets", "linkdir")); err != nil {
		t.Logf("directory symlink not available: %v", err)
	}
	// 内置 L1 模块不参与插件资产注入，即使目录里存在 assets。
	writePluginAssetTestPlugin(t, pluginDir, "smtp-mailer", map[string]string{"assets/builtin.css": "b{}"})

	a := pluginTestApp(t, "", pluginDir)
	a.builtinModules["smtp-mailer"] = builtinModule{Slug: "smtp-mailer", Name: "SMTP"}
	if err := a.bus.OnOwned("hook-owner", "front_head", 10, hook.FailOpen, func(ctx context.Context, args ...any) (any, error) {
		appendHookOutput(ctx, "hook-owner", `<meta name="hook-head" content="1">`)
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.bus.OnOwned("hook-owner", "front_footer", 10, hook.FailOpen, func(ctx context.Context, args ...any) (any, error) {
		appendHookOutput(ctx, "hook-owner", `<div data-hook-foot="1"></div>`)
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}

	opts := map[string]string{
		"active_plugins":          `["zeta","alpha","zeta","smtp-mailer","missing-plugin","Bad_Slug!"]`,
		"require_signed_packages": "0",
	}
	s, _ := pluginTestRequest(t, a, http.MethodGet, "/", opts)
	head := a.actionHTML(s, "front_head")
	foot := a.actionHTML(s, "front_footer")

	if !strings.Contains(head, `<meta name="hook-head" content="1">`) {
		t.Fatalf("front_head hook output lost alongside plugin assets: %q", head)
	}
	if !strings.Contains(foot, `<div data-hook-foot="1"></div>`) {
		t.Fatalf("front_footer hook output lost alongside plugin assets: %q", foot)
	}
	wantCSS := []string{
		"/plugins/alpha/assets/two.css",
		"/plugins/zeta/assets/a.css",
		"/plugins/zeta/assets/b.css",
		"/plugins/zeta/assets/sub/x.css",
	}
	wantJS := []string{
		"/plugins/alpha/assets/one.js",
		"/plugins/zeta/assets/app.js",
		"/plugins/zeta/assets/sub/inner.js",
	}
	if got := pluginAssetURLs(t, pluginAssetCSSTag, head); !reflect.DeepEqual(got, wantCSS) {
		t.Fatalf("front_head plugin CSS = %v, want %v (full=%q)", got, wantCSS, head)
	}
	if got := pluginAssetURLs(t, pluginAssetJSTag, foot); !reflect.DeepEqual(got, wantJS) {
		t.Fatalf("front_footer plugin JS = %v, want %v (full=%q)", got, wantJS, foot)
	}
	if strings.Count(head, "<script") != 0 || strings.Count(foot, "inline") != 0 {
		t.Fatalf("unexpected inline content in injected tags: head=%q foot=%q", head, foot)
	}
	for _, banned := range []string{"hidden", "evil", "notes.txt", "readme", "bad name", "builtin", "missing", "Bad_Slug"} {
		if strings.Contains(head, banned) || strings.Contains(foot, banned) {
			t.Errorf("filtered plugin asset %q leaked into output: head=%q foot=%q", banned, head, foot)
		}
	}
	if _, ok := s.cache[pluginAssetCacheKey].(*pluginAssetBundle); !ok {
		t.Fatal("plugin assets were not cached in reqState.cache")
	}
	// 同一请求再次渲染动作：资源仍每个动作只注入一次，且直接命中缓存。
	if got := pluginAssetURLs(t, pluginAssetCSSTag, a.actionHTML(s, "front_head")); !reflect.DeepEqual(got, wantCSS) {
		t.Fatalf("second front_head injection = %v, want %v", got, wantCSS)
	}

	// 无插件回调（空总线）也必须有内核资产注入。
	noBus := pluginTestApp(t, "", pluginDir)
	noBus.builtinModules["smtp-mailer"] = builtinModule{Slug: "smtp-mailer", Name: "SMTP"}
	noBus.bus = nil
	sNoBus, _ := pluginTestRequest(t, noBus, http.MethodGet, "/", opts)
	if got := pluginAssetURLs(t, pluginAssetCSSTag, noBus.actionHTML(sNoBus, "front_head")); !reflect.DeepEqual(got, wantCSS) {
		t.Fatalf("bus-less front_head assets = %v, want %v", got, wantCSS)
	}

	inactive, _ := pluginTestRequest(t, a, http.MethodGet, "/", map[string]string{
		"active_plugins": `["missing-plugin","Bad_Slug!"]`, "require_signed_packages": "0",
	})
	if got := a.actionHTML(inactive, "front_head"); pluginAssetCSSTag.MatchString(got) || pluginAssetJSTag.MatchString(got) {
		t.Fatalf("inactive/missing plugins must not inject assets: %q", got)
	}
	if got := a.actionHTML(inactive, "front_footer"); pluginAssetJSTag.MatchString(got) {
		t.Fatalf("inactive/missing plugins must not inject JS: %q", got)
	}
	builtinOnly, _ := pluginTestRequest(t, a, http.MethodGet, "/", map[string]string{
		"active_plugins": `["smtp-mailer"]`, "require_signed_packages": "0",
	})
	if got := a.actionHTML(builtinOnly, "front_head"); pluginAssetCSSTag.MatchString(got) || pluginAssetJSTag.MatchString(got) {
		t.Fatalf("builtin module assets must not be injected: %q", got)
	}
}

func testEd25519Key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func trustStoreWithPublicKey(t *testing.T, pub ed25519.PublicKey) *signature.TrustStore {
	t.Helper()
	dir := t.TempDir()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, "test-ed25519.pub.pem"), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := signature.LoadTrustStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestPluginAssetsSignatureGate(t *testing.T) {
	pluginDir := t.TempDir()
	pub, priv := testEd25519Key(t)
	_, untrustedPriv := testEd25519Key(t)
	store := trustStoreWithPublicKey(t, pub)

	writePluginAssetTestPlugin(t, pluginDir, "unsigned", map[string]string{
		"assets/unsigned.css": "u{}", "assets/unsigned.js": "u();",
	})
	signedDir := writePluginAssetTestPlugin(t, pluginDir, "signed", map[string]string{
		"assets/signed.css": "s{}", "assets/nested/signed.js": "s();",
	})
	if _, err := signature.SignPackage("plugin", "signed", signedDir, priv); err != nil {
		t.Fatalf("sign signed fixture: %v", err)
	}
	tamperedDir := writePluginAssetTestPlugin(t, pluginDir, "tampered", map[string]string{
		"assets/tampered.js": "t();",
	})
	if _, err := signature.SignPackage("plugin", "tampered", tamperedDir, priv); err != nil {
		t.Fatalf("sign tampered fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tamperedDir, "assets", "tampered.js"), []byte("t();/*changed after signing*/"), 0o600); err != nil {
		t.Fatal(err)
	}
	untrustedDir := writePluginAssetTestPlugin(t, pluginDir, "untrusted", map[string]string{
		"assets/untrusted.js": "x();",
	})
	if _, err := signature.SignPackage("plugin", "untrusted", untrustedDir, untrustedPriv); err != nil {
		t.Fatalf("sign untrusted fixture: %v", err)
	}
	// 没有任何 .css/.js 的未签名插件不应触发验签，也不产生输出。
	writePluginAssetTestPlugin(t, pluginDir, "plain", map[string]string{"assets/readme.txt": "no assets"})

	a := pluginTestApp(t, "", pluginDir)
	a.signatures = store
	active := `["signed","unsigned","tampered","untrusted","plain"]`

	required, _ := pluginTestRequest(t, a, http.MethodGet, "/", map[string]string{
		"active_plugins": active, "require_signed_packages": "1",
	})
	if got := pluginAssetURLs(t, pluginAssetCSSTag, a.actionHTML(required, "front_head")); !reflect.DeepEqual(got, []string{"/plugins/signed/assets/signed.css"}) {
		t.Fatalf("require_signed_packages=1 CSS = %v", got)
	}
	if got := pluginAssetURLs(t, pluginAssetJSTag, a.actionHTML(required, "front_footer")); !reflect.DeepEqual(got, []string{"/plugins/signed/assets/nested/signed.js"}) {
		t.Fatalf("require_signed_packages=1 JS = %v", got)
	}

	optional, _ := pluginTestRequest(t, a, http.MethodGet, "/", map[string]string{
		"active_plugins": active, "require_signed_packages": "0",
	})
	wantOptionalCSS := []string{"/plugins/signed/assets/signed.css", "/plugins/unsigned/assets/unsigned.css"}
	if got := pluginAssetURLs(t, pluginAssetCSSTag, a.actionHTML(optional, "front_head")); !reflect.DeepEqual(got, wantOptionalCSS) {
		t.Fatalf("require_signed_packages=0 CSS = %v, want %v", got, wantOptionalCSS)
	}
	wantOptionalJS := []string{"/plugins/signed/assets/nested/signed.js", "/plugins/unsigned/assets/unsigned.js"}
	if got := pluginAssetURLs(t, pluginAssetJSTag, a.actionHTML(optional, "front_footer")); !reflect.DeepEqual(got, wantOptionalJS) {
		t.Fatalf("require_signed_packages=0 JS = %v, want %v", got, wantOptionalJS)
	}
	// 缺失信任库时默认仍拒绝未签名插件资源（fail-closed）。
	noTrust := pluginTestApp(t, "", pluginDir)
	sNoTrust, _ := pluginTestRequest(t, noTrust, http.MethodGet, "/", map[string]string{
		"active_plugins": active, "require_signed_packages": "1",
	})
	if got := a.actionHTML(sNoTrust, "front_footer"); got != "" {
		t.Fatalf("missing trust store must not inject plugin JS: %q", got)
	}
}

func TestPluginAssetsStaticRouteBounded(t *testing.T) {
	pluginDir := t.TempDir()
	writePluginAssetTestPlugin(t, pluginDir, "demo", map[string]string{
		"assets/style.css":       "body{color:red}",
		"assets/.secret.css":     "hidden{}",
		"assets/js/app.js":       "app();",
		"assets/other/notes.txt": "txt",
	})
	a := pluginTestApp(t, "", pluginDir)

	get := func(target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		a.serveStatic(rec, req)
		return rec
	}
	if rec := get("/plugins/demo/assets/style.css"); rec.Code != http.StatusOK || rec.Body.String() != "body{color:red}" {
		t.Fatalf("plugin CSS static serve status=%d body=%q", rec.Code, rec.Body.String())
	}
	if rec := get("/plugins/demo/assets/js/app.js"); rec.Code != http.StatusOK || rec.Body.String() != "app();" {
		t.Fatalf("plugin JS static serve status=%d body=%q", rec.Code, rec.Body.String())
	}
	for _, target := range []string{
		"/plugins/demo/assets/../plugin.json",
		"/plugins/demo/assets/%2e%2e/plugin.json",
		"/plugins/demo/assets/js/../../plugin.json",
		"/plugins/demo/assets/.secret.css",
		"/plugins/demo/plugin.json",
		"/plugins/demo/main.lua",
		"/plugins/demo/other/notes.txt",
		"/plugins/demo/assets/",
		"/plugins/demo/assets",
	} {
		if rec := get(target); rec.Code != http.StatusNotFound {
			t.Errorf("static route %q status=%d, want 404", target, rec.Code)
		}
	}
	postReq := httptest.NewRequest(http.MethodPost, "/plugins/demo/assets/style.css", nil)
	postRec := httptest.NewRecorder()
	a.serveStatic(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST static asset status=%d, want 405", postRec.Code)
	}
}

func TestPluginUploadAllowlistIncludesJSOnlyStatic(t *testing.T) {
	for _, ext := range []string{".css", ".js", ".json", ".lua", ".wasm", ".sig", ".png"} {
		if !pluginUploadAllowedExt[ext] {
			t.Errorf("plugin upload allowlist missing %s", ext)
		}
	}
	for _, ext := range []string{".html", ".htm", ".xhtml", ".php", ".phtml", ".jsp", ".asp", ".aspx", ".cgi", ".sh", ".bat", ".ps1", ".exe", ".py", ".pl", ".rb"} {
		if pluginUploadAllowedExt[ext] {
			t.Errorf("plugin upload allowlist must reject executable extension %s", ext)
		}
	}
}

func TestBundledSignedPackagesAndThemeAssetsCleanup(t *testing.T) {
	root := filepath.Join("..", "..")
	store, err := signature.DefaultTrustStore()
	if err != nil {
		t.Fatalf("default trust store: %v", err)
	}
	ids := strings.Join(store.KeyIDs(), ",")
	if !strings.Contains(ids, release2026KeyID) || !strings.Contains(ids, release2027KeyID) {
		t.Fatalf("embedded trusted keys missing release keys: %v", store.KeyIDs())
	}
	checks := []struct {
		kind string
		slug string
		dir  string
		key  string
	}{
		{"plugin", "hello-world-wasm", filepath.Join(root, "plugins", "hello-world-wasm"), release2026KeyID},
		{"plugin", "hello-world-tinygo", filepath.Join(root, "plugins", "hello-world-tinygo"), release2026KeyID},
		{"plugin", "hello-world-rust", filepath.Join(root, "plugins", "hello-world-rust"), release2026KeyID},
		{"theme", "wasm-demo", filepath.Join(root, "web", "themes", "wasm-demo"), release2027KeyID},
	}
	for _, c := range checks {
		res, err := signature.VerifyPackage(c.kind, c.slug, c.dir, store)
		if err != nil {
			t.Errorf("bundled %s %s signature verification failed: %v", c.kind, c.slug, err)
			continue
		}
		if res.KeyID != c.key {
			t.Errorf("bundled %s %s signed by key_id %s, want %s", c.kind, c.slug, res.KeyID, c.key)
		}
	}

	if _, err := os.Stat(filepath.Join(root, "web", "themes", "wasm-demo", "assets", "bangumi-wall.css")); !os.IsNotExist(err) {
		t.Fatalf("wasm-demo must not carry theme-owned plugin CSS bangumi-wall.css: err=%v", err)
	}
	header, err := os.ReadFile(filepath.Join(root, "web", "themes", "wasm-demo", "templates", "header.html"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(header), "bangumi-wall.css") {
		t.Fatalf("wasm-demo header still references bangumi-wall.css")
	}
	if !strings.Contains(string(header), `{{doAction "front_head"}}`) {
		t.Fatalf("wasm-demo header lost kernel front_head hook point")
	}
	themesRoot := filepath.Join(root, "web", "themes")
	err = filepath.WalkDir(themesRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".html", ".css", ".js", ".json", ".svg":
		default:
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(raw), "bangumi-wall.css") {
			t.Errorf("theme-owned plugin CSS reference remains in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
