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
)

func renderThemeListForTest(t *testing.T, data map[string]any) string {
	t.Helper()
	cfg := configForTest()
	a := &App{cfg: cfg}
	req := httptest.NewRequest(http.MethodGet, "/admin/theme/list", nil)
	s := &reqState{
		app: a, r: req, ctx: req.Context(),
		opts: map[string]string{}, cache: map[string]any{},
		sess:        &Session{CSRF: "theme-list-test-csrf", Extra: map[string]string{}},
		loaded:      true,
		user:        &User{ID: 1, Username: "admin", Nickname: "管理员", Role: "admin", Status: 1},
		adminAction: "theme/list",
	}
	data["pageTitle"] = "主题"
	out, err := a.executeAdminTheme(s, "admin-default", "theme_list", data)
	if err != nil {
		t.Fatalf("render theme_list: %v", err)
	}
	return string(out)
}

func TestThemeListTemplateUsesHiddenConfirmAndMBLimit(t *testing.T) {
	content := readAdminThemeFile(t, "templates/pages/theme_list.html")
	for _, marker := range []string{
		`type="hidden" name="img_confirm" value="1"`,
		`data-confirm-password`,
		`name="img_token"`,
		`name="img_hosts_text"`,
		`一键授权并启用`,
		`重新确认`,
		`最大 {{.uploadLimitMB}} MB`,
		`{{csrfField}}`,
	} {
		if !strings.Contains(content, marker) {
			t.Errorf("theme_list.html missing marker %q", marker)
		}
	}
	if strings.Contains(content, `name="cap_token"`) {
		t.Error("theme_list.html must not reference plugin capability field cap_token")
	}
	if strings.Contains(content, `type="checkbox" name="img_confirm"`) {
		t.Error("theme_list.html must not keep visible img_confirm checkbox")
	}
	if strings.Contains(content, "字节") || strings.Contains(content, "KiB") {
		t.Error("theme_list.html must not expose byte/KiB space units")
	}
	if issue := adminTemplateInlineScriptIssue(content); issue != "" {
		t.Errorf("theme_list.html depends on %s (CSP script-src 'self' blocks it)", issue)
	}
	assertAdminFormsConfirmPassword(t, "theme_list.html", "theme/activate")
}

func TestThemeListRendersHiddenConfirmPrefillAndMBLimit(t *testing.T) {
	digest := strings.Repeat("d", 64)
	tokenA, tokenB, tokenC := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	themes := []themeListing{
		{Dir: "default", Name: "Default", Version: "1.0.0", Type: "front"},
		{Dir: "decl-theme", Name: "Decl Theme", Version: "1.0.0", Type: "front"},
		{Dir: "active-theme", Name: "Active Theme", Version: "1.0.0", Type: "front"},
		{Dir: "admin-default", Name: "Admin Default", Version: "1.0.0", Type: "admin"},
	}
	media := map[string]imgApprovalInfo{
		"default":       {Valid: true, Hosts: []string{}, Selected: []string{}, Digest: digest, Token: tokenA, Approved: false},
		"decl-theme":    {Valid: true, Hosts: []string{"*.cdn.example.com", "img.example.com"}, Selected: []string{"*.cdn.example.com", "img.example.com"}, Digest: digest, Token: tokenB, Approved: false},
		"active-theme":  {Valid: true, Hosts: []string{"active.example.com"}, Selected: []string{"active.example.com"}, Digest: digest, Token: tokenC, Approved: true},
		"admin-default": {Valid: true, Hosts: []string{}, Selected: []string{}, Digest: digest, Token: strings.Repeat("e", 64), Approved: false},
	}
	page := renderThemeListForTest(t, map[string]any{
		"themes": themes, "mediaApproval": media, "active": "active-theme", "activeAdmin": "admin-default",
		"uploadLimitMB": archiveMaxBytes >> 20,
	})

	if got := strings.Count(page, `name="img_confirm" value="1"`); got != 3 {
		t.Errorf("hidden img_confirm=1 count=%d want 3 (one per visible activation/reconfirm form)", got)
	}
	if strings.Contains(page, `type="checkbox" name="img_confirm"`) {
		t.Fatal("visible img_confirm checkbox must be removed")
	}
	if !strings.Contains(page, "最大 10 MB") {
		t.Error("theme upload label must render 10 MB from uploadLimitMB")
	}
	if strings.Contains(page, "10485760") || strings.Contains(page, "字节") || strings.Contains(page, "KiB") {
		t.Error("theme_list must not expose byte/KiB space units")
	}

	assertTextareaContains(t, page, "img_hosts_text", "*.cdn.example.com,img.example.com")
	assertTextareaContains(t, page, "img_hosts_text", "active.example.com")
	for _, token := range []string{tokenA, tokenB, tokenC} {
		if !strings.Contains(page, `value="`+token+`"`) {
			t.Errorf("theme activation form missing session token %q", token)
		}
	}
	if got := strings.Count(page, "一键授权并启用</button>"); got != 2 {
		t.Errorf("inactive one-click authorize+enable buttons=%d want 2", got)
	}
	if got := strings.Count(page, "重新确认</button>"); got != 1 {
		t.Errorf("current theme reconfirm buttons=%d want 1", got)
	}
	if strings.Contains(page, "启用主题</button>") {
		t.Error("theme_list must use one-click confirmation wording instead of manual enable wording")
	}

	activateForms := 0
	for _, tag := range adminStyleFormOpenPattern.FindAllString(page, -1) {
		if !strings.Contains(tag, "theme/activate") {
			continue
		}
		activateForms++
		if !strings.Contains(tag, "data-confirm-password") {
			t.Errorf("theme activate form missing data-confirm-password: %s", tag)
		}
		if strings.Contains(tag, "confirm-submit") {
			t.Errorf("theme activate form combines confirm-submit with data-confirm-password: %s", tag)
		}
	}
	if activateForms != 3 {
		t.Errorf("theme activate forms=%d want 3", activateForms)
	}
	if issue := adminTemplateInlineScriptIssue(page); issue != "" {
		t.Errorf("rendered theme_list depends on %s", issue)
	}
}

func TestThemeDeclaredMediaHostsPrefillOneClickApproval(t *testing.T) {
	themesDir := t.TempDir()
	dir := filepath.Join(themesDir, "decl-theme")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "theme.json"), []byte(`{"slug":"decl-theme","name":"Decl","version":"1.0.0","type":"front","contract":"front-1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "external-media.json"), []byte(`{"img_hosts":["Img.Example.com","*.CDN.example.com"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := configForTest()
	cfg.ThemeDir = themesDir
	app := &App{cfg: cfg}
	s := &reqState{app: app, opts: map[string]string{}, cache: map[string]any{}, sess: &Session{}}

	info := s.imgApprovalInfo("theme", "decl-theme")
	want := []string{"*.cdn.example.com", "img.example.com"}
	if !info.Valid || info.Approved || len(info.Token) != 64 || info.Digest == "" {
		t.Fatalf("unapproved theme declaration info invalid: %#v", info)
	}
	if !equalStringSlices(info.Hosts, want) || !equalStringSlices(info.Selected, want) {
		t.Fatalf("declared theme hosts not prefilled: hosts=%v selected=%v want=%v", info.Hosts, info.Selected, want)
	}
	if hosts, ok := s.validateImgApproval("theme", "decl-theme", info.Token, strings.Join(info.Selected, ",")); !ok || !equalStringSlices(hosts, want) {
		t.Fatalf("prefilled theme host selection must validate: %v ok=%v", hosts, ok)
	}
	if _, ok := s.validateImgApproval("theme", "decl-theme", info.Token, "evil.example.com"); ok {
		t.Fatal("undeclared theme media host must be rejected")
	}
}

func TestAdminDefaultLangPacksUseMBUnits(t *testing.T) {
	legacyUnit := regexp.MustCompile(`(?i)(?:字节|KiB|MiB|\bKB\b)`)
	unspacedUnit := regexp.MustCompile(`(?:[0-9]+(?:\.[0-9]+)?|%s)(?:KB|kB|KiB|MB|MiB|GB|GiB|字节)`)
	expected := map[string][]string{
		"admin.zipsafe.upload_server_limit": {"%s MB"},
		"admin.zipsafe.zip_too_large":       {"%s MB"},
		"admin.post.field_cover":            {"2 MB"},
		"admin.theme.zip_too_large":         {"10 MB"},
		"admin.theme.upload_tip":            {"%s MB", "10 MB"},
		"admin.plugin.upload_tip":           {"%s MB", "10 MB"},
		"admin.profile.avatar":              {"1 MB"},
		"admin.upload.image_size":           {"2 MB"},
		"admin.upload.avatar_size":          {"1 MB"},
	}
	for _, name := range []string{"zh_CN.json", "en_US.json"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "web", "themes", "admin-default", "langs", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var messages map[string]string
		if err := json.Unmarshal(raw, &messages); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for key, value := range messages {
			if match := legacyUnit.FindString(value); match != "" {
				t.Errorf("%s key %s still uses legacy/byte space unit %q: %q", name, key, match, value)
			}
			if match := unspacedUnit.FindString(value); match != "" {
				t.Errorf("%s key %s has unspaced space unit %q: %q", name, key, match, value)
			}
		}
		for key, parts := range expected {
			value, ok := messages[key]
			if !ok {
				t.Errorf("%s missing key %s", name, key)
				continue
			}
			for _, part := range parts {
				if !strings.Contains(value, part) {
					t.Errorf("%s key %s=%q must contain %q", name, key, value, part)
				}
			}
		}
	}
}

func TestPluginConfigInvalidValueMessageUsesMB(t *testing.T) {
	if !strings.Contains(pluginConfigInvalidValueMessage, "约 0.004 MB") {
		t.Errorf("plugin config error message must express 4096 bytes in MB: %q", pluginConfigInvalidValueMessage)
	}
	if strings.Contains(pluginConfigInvalidValueMessage, "字节") || strings.Contains(pluginConfigInvalidValueMessage, "KiB") {
		t.Errorf("plugin config error message must not expose byte units: %q", pluginConfigInvalidValueMessage)
	}
}
