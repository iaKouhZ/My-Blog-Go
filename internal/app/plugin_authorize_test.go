package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"myblog/internal/wasm"
)

func writeAuthorizeFixture(t *testing.T, root, slug string, files map[string]string) {
	t.Helper()
	dir := filepath.Join(root, slug)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWasmInfoDefaultsToNormalizedDeclaredGrant(t *testing.T) {
	pluginsDir := t.TempDir()
	const slug = "prefill-wasm"
	writeAuthorizeFixture(t, pluginsDir, slug, map[string]string{
		"plugin.json": `{"slug":"prefill-wasm","name":"Prefill","version":"1.0.0","hooks":["front_footer"],"capabilities":{"storage":true,"clock":true,"http_fetch":["API.Example.com","*.CDN.example.com"],"ext_media":["i1.example.com","i0.example.com"]}}`,
	})
	cfg := configForTest()
	cfg.PluginDir = pluginsDir
	app := &App{cfg: cfg}
	s := &reqState{app: app, opts: map[string]string{}, sess: &Session{}, cache: map[string]any{}}

	info := s.wasmInfo(slug)
	if !info.Valid || info.Approved || len(info.Token) != 64 || info.Digest == "" {
		t.Fatalf("unapproved manifest info invalid: %#v", info)
	}
	wantHTTP := []string{"*.cdn.example.com", "api.example.com"}
	wantExt := []string{"i0.example.com", "i1.example.com"}
	if !info.Declared.Storage || !info.Declared.Clock || !equalStringSlices(info.Declared.HTTPFetch, wantHTTP) || !equalStringSlices(info.Declared.ExtMedia, wantExt) {
		t.Fatalf("declared grant not normalized: %#v", info.Declared)
	}
	if !info.Selected.Storage || !info.Selected.Clock || !equalStringSlices(info.Selected.HTTPFetch, wantHTTP) || !equalStringSlices(info.Selected.ExtMedia, wantExt) {
		t.Fatalf("unapproved Selected must default to normalized declaration: %#v", info.Selected)
	}
	m, _, err := app.readWasmManifest(slug)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wasm.NormalizeGrant(m, info.Selected); err != nil {
		t.Fatalf("default selection must satisfy NormalizeGrant/ValidateGrant: %v", err)
	}
	for _, host := range info.Selected.HTTPFetch {
		if !containsString(info.Declared.HTTPFetch, host) {
			t.Fatalf("default selection leaked undeclared http host %q", host)
		}
	}
	for _, host := range info.Selected.ExtMedia {
		if !containsString(info.Declared.ExtMedia, host) {
			t.Fatalf("default selection leaked undeclared media host %q", host)
		}
	}

	approved := wasmGrantRecord{Digest: info.Digest, Grant: wasm.Grant{
		Storage: true, Clock: false, HTTPFetch: []string{"api.example.com"}, ExtMedia: []string{"i1.example.com"},
	}}
	raw, _ := json.Marshal(approved)
	s.opts[s.app.wasmGrantKey(slug)] = string(raw)
	info = s.wasmInfo(slug)
	if !info.Approved || !info.Selected.Storage || info.Selected.Clock || !equalStringSlices(info.Selected.HTTPFetch, []string{"api.example.com"}) || !equalStringSlices(info.Selected.ExtMedia, []string{"i1.example.com"}) {
		t.Fatalf("approved selection not loaded from stored subset: %#v", info.Selected)
	}

	tampered := wasmGrantRecord{Digest: info.Digest, Grant: wasm.Grant{HTTPFetch: []string{"evil.example.com"}}}
	raw, _ = json.Marshal(tampered)
	s.opts[s.app.wasmGrantKey(slug)] = string(raw)
	info = s.wasmInfo(slug)
	if info.Approved {
		t.Fatal("stored grant with undeclared host must not be treated as approved")
	}
	if containsString(info.Selected.HTTPFetch, "evil.example.com") || !equalStringSlices(info.Selected.HTTPFetch, wantHTTP) {
		t.Fatalf("tampered grant leaked undeclared host into Selected: %#v", info.Selected)
	}
	if grant, ok := s.validateWasmGrant(slug, info.Token, true, true, "api.example.com", "i0.example.com"); !ok || !grant.Storage || !grant.Clock || !equalStringSlices(grant.HTTPFetch, []string{"api.example.com"}) || !equalStringSlices(grant.ExtMedia, []string{"i0.example.com"}) {
		t.Fatalf("declared subset should validate: %#v ok=%v", grant, ok)
	}
	if _, ok := s.validateWasmGrant(slug, info.Token, true, true, "evil.example.com", "i0.example.com"); ok {
		t.Fatal("undeclared http_fetch host must be rejected")
	}
	if _, ok := s.validateWasmGrant(slug, info.Token, true, true, "api.example.com", "evil.example.com"); ok {
		t.Fatal("undeclared ext_media host must be rejected")
	}
	if _, ok := s.validateWasmGrant(slug, strings.Repeat("0", 64), true, true, "api.example.com", "i0.example.com"); ok {
		t.Fatal("bad capability token must be rejected")
	}
}

func TestExternalMediaApprovalPrefillsDeclaredHosts(t *testing.T) {
	pluginsDir := t.TempDir()
	const slug = "ext-demo"
	writeAuthorizeFixture(t, pluginsDir, slug, map[string]string{
		"plugin.json":         `{"slug":"ext-demo","name":"Ext","version":"1.0.0","hooks":["front_footer"]}`,
		"external-media.json": `{"img_hosts":["Img.Example.com","*.CDN.example.com","img.example.com"]}`,
	})
	cfg := configForTest()
	cfg.PluginDir = pluginsDir
	app := &App{cfg: cfg}
	s := &reqState{app: app, opts: map[string]string{}, sess: &Session{}, cache: map[string]any{}}

	info := s.imgApprovalInfo("plugin", slug)
	want := []string{"*.cdn.example.com", "img.example.com"}
	if !info.Valid || info.Approved || len(info.Token) != 64 || info.Digest == "" {
		t.Fatalf("unapproved external-media info invalid: %#v", info)
	}
	if !equalStringSlices(info.Hosts, want) || !equalStringSlices(info.Selected, want) {
		t.Fatalf("declared/img hosts default mismatch hosts=%v selected=%v want=%v", info.Hosts, info.Selected, want)
	}
	s.opts[s.imgSelectionKey("plugin", slug)] = "img.example.com"
	if again := s.imgApprovalInfo("plugin", slug); !equalStringSlices(again.Selected, want) {
		t.Fatalf("unapproved default must still prefill full declaration, got %v", again.Selected)
	}
	if hosts, ok := s.validateImgApproval("plugin", slug, info.Token, "img.example.com"); !ok || !equalStringSlices(hosts, []string{"img.example.com"}) {
		t.Fatalf("declared subset should validate: %v ok=%v", hosts, ok)
	}
	if _, ok := s.validateImgApproval("plugin", slug, info.Token, "evil.example.com"); ok {
		t.Fatal("undeclared media host must be rejected")
	}
	if _, ok := s.validateImgApproval("plugin", slug, strings.Repeat("0", 64), "img.example.com"); ok {
		t.Fatal("bad media token must be rejected")
	}
}

func renderPluginListForTest(t *testing.T, data map[string]any) string {
	t.Helper()
	cfg := configForTest()
	a := &App{cfg: cfg}
	req := httptest.NewRequest(http.MethodGet, "/admin/plugin/list", nil)
	s := &reqState{
		app: a, r: req, ctx: req.Context(),
		opts: map[string]string{}, cache: map[string]any{},
		sess:        &Session{CSRF: "plugin-list-test-csrf", Extra: map[string]string{}},
		loaded:      true,
		user:        &User{ID: 1, Username: "admin", Nickname: "管理员", Role: "admin", Status: 1},
		adminAction: "plugin/list",
	}
	data["pageTitle"] = "插件"
	out, err := a.executeAdminTheme(s, "admin-default", "plugin_list", data)
	if err != nil {
		t.Fatalf("render plugin_list: %v", err)
	}
	return string(out)
}

func assertTextareaContains(t *testing.T, page, name, want string) {
	t.Helper()
	re := regexp.MustCompile(`(?s)<textarea[^>]*name="` + regexp.QuoteMeta(name) + `"[^>]*>\s*` + regexp.QuoteMeta(want) + `\s*</textarea>`)
	if !re.MatchString(page) {
		t.Errorf("textarea %s not prefilled with %q", name, want)
	}
}

func TestPluginListTemplateOneClickAndPrefilledDefaults(t *testing.T) {
	digest := strings.Repeat("a", 64)
	tokenPrefix := "imgtok-"
	plugins := []pluginListing{
		{Slug: "l2-ext", Name: "L2 Ext", Version: "1.0.0", Runtime: "L2", Active: false},
		{Slug: "l3-wasm", Name: "L3 Wasm", Version: "1.0.0", Runtime: "L3", Active: false},
		{Slug: "l2-active", Name: "L2 Active", Version: "1.0.0", Runtime: "L2", Active: true},
		{Slug: "l3-active", Name: "L3 Active", Version: "1.0.0", Runtime: "L3", Active: true},
	}
	media := map[string]imgApprovalInfo{
		"l2-ext":    {Valid: true, Hosts: []string{"*.cdn.example.com", "img.example.com"}, Selected: []string{"*.cdn.example.com", "img.example.com"}, Digest: digest, Token: tokenPrefix + "l2", Approved: false},
		"l3-wasm":   {Valid: true, Hosts: []string{}, Selected: []string{}, Digest: digest, Token: tokenPrefix + "l3", Approved: false},
		"l2-active": {Valid: true, Hosts: []string{"active.example.com"}, Selected: []string{"active.example.com"}, Digest: digest, Token: tokenPrefix + "active", Approved: false},
		"l3-active": {Valid: true, Hosts: []string{}, Selected: []string{}, Digest: digest, Token: tokenPrefix + "l3active", Approved: true},
	}
	grants := map[string]wasmGrantInfo{
		"l3-wasm": {
			Valid: true, Digest: digest, Token: "captok-l3", Approved: false,
			Declared: wasm.Grant{Storage: true, Clock: true, HTTPFetch: []string{"api.example.com"}, ExtMedia: []string{"i0.example.com", "i1.example.com"}},
			Selected: wasm.Grant{Storage: true, Clock: true, HTTPFetch: []string{"api.example.com"}, ExtMedia: []string{"i0.example.com", "i1.example.com"}},
		},
		"l3-active": {
			Valid: true, Digest: digest, Token: "captok-l3active", Approved: true,
			Declared: wasm.Grant{Storage: true, Clock: true, HTTPFetch: []string{"api.example.com"}, ExtMedia: []string{"img.example.com", "i0.example.com"}},
			Selected: wasm.Grant{Storage: true, Clock: true, HTTPFetch: []string{"api.example.com"}, ExtMedia: []string{}},
		},
	}
	signatures := map[string]packageSignatureState{
		"l3-wasm":   {Valid: true, KeyID: strings.Repeat("b", 64)},
		"l3-active": {Valid: true, KeyID: strings.Repeat("b", 64)},
	}
	page := renderPluginListForTest(t, map[string]any{
		"plugins": plugins, "mediaApproval": media, "wasmGrants": grants, "signatures": signatures,
		"signatureRequired": true, "orphans": []string{}, "uploadLimitMB": archiveMaxBytes >> 20,
	})

	assertTextareaContains(t, page, "img_hosts_text", "*.cdn.example.com,img.example.com")
	assertTextareaContains(t, page, "img_hosts_text", "active.example.com")
	assertTextareaContains(t, page, "cap_http_hosts", "api.example.com")
	assertTextareaContains(t, page, "cap_ext_hosts", "i0.example.com,i1.example.com")
	assertTextareaContains(t, page, "cap_ext_hosts", "img.example.com,i0.example.com")
	for _, name := range []string{"cap_storage", "cap_clock"} {
		re := regexp.MustCompile(`(?s)<input[^>]*name="` + name + `"[^>]*checked`)
		if !re.MatchString(page) {
			t.Errorf("declared capability %s checkbox not checked by default", name)
		}
	}
	if got := strings.Count(page, `name="img_confirm" value="1"`); got != 4 {
		t.Errorf("hidden img_confirm=1 count=%d want 4 (one per activation/reauthorize form)", got)
	}
	if strings.Contains(page, `type="checkbox" name="img_confirm"`) {
		t.Fatal("visible img_confirm checkbox must be removed")
	}
	if !strings.Contains(page, "最大 10 MB") {
		t.Error("plugin upload label must render 10 MB from uploadLimitMB")
	}
	if strings.Contains(page, "10485760") || strings.Contains(page, "字节") || strings.Contains(page, "4 KiB") {
		t.Error("plugin_list must not expose byte/KiB space units")
	}
	if got := strings.Count(page, "约 0.004 MB/键"); got != 2 {
		t.Errorf("storage capability MB labels=%d want 2", got)
	}
	if got := strings.Count(page, "一键授权并启用</button>"); got != 2 {
		t.Errorf("inactive one-click authorize+enable buttons=%d want 2", got)
	}
	if got := strings.Count(page, "一键授权</button>"); got != 2 {
		t.Errorf("active one-click reauthorize buttons=%d want 2", got)
	}
	for _, token := range []string{"imgtok-l2", "captok-l3", "imgtok-active", "captok-l3active"} {
		if !strings.Contains(page, `value="`+token+`"`) {
			t.Errorf("activation form missing session token %q", token)
		}
	}
	activateForms := 0
	for _, tag := range regexp.MustCompile(`(?s)<form\b[^>]*>`).FindAllString(page, -1) {
		if !strings.Contains(tag, "plugin/activate") {
			continue
		}
		activateForms++
		if !strings.Contains(tag, "data-confirm-password") {
			t.Errorf("plugin activate form missing data-confirm-password: %s", tag)
		}
		if strings.Contains(tag, "confirm-submit") {
			t.Errorf("plugin activate form combines confirm-submit with data-confirm-password: %s", tag)
		}
	}
	if activateForms != 4 {
		t.Errorf("plugin activate forms=%d want 4", activateForms)
	}

	approvedPage := renderPluginListForTest(t, map[string]any{
		"plugins":           []pluginListing{{Slug: "l2-done", Name: "L2 Done", Version: "1.0.0", Runtime: "L2", Active: true}},
		"mediaApproval":     map[string]imgApprovalInfo{"l2-done": {Valid: true, Hosts: []string{"done.example.com"}, Selected: []string{"done.example.com"}, Digest: digest, Token: "imgtok-done", Approved: true}},
		"wasmGrants":        map[string]wasmGrantInfo{},
		"signatures":        map[string]packageSignatureState{},
		"signatureRequired": true, "orphans": []string{}, "uploadLimitMB": archiveMaxBytes >> 20,
	})
	if strings.Contains(approvedPage, "plugin/activate") || strings.Contains(approvedPage, "一键授权") {
		t.Fatal("already approved active plugin should not expose reauthorize form")
	}
	if !strings.Contains(approvedPage, "最大 10 MB") {
		t.Error("plugin upload label must render MB limit")
	}
}
