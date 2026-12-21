package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"myblog/internal/zip"
)

const archiveMaxBytes = 10 << 20

type themeSettingOption struct {
	Value string
	Label string
}

type themeSettingField struct {
	Key       string
	Label     string
	Type      string
	Hint      string
	Default   string
	MaxLength int
	Options   []themeSettingOption
}

var settingKeyPattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
var settingOptionPattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

func (s *reqState) storedActiveTheme(kind string) string {
	def, optKey := "default", "active_theme"
	if kind == "admin" {
		def, optKey = "admin-default", "active_admin_theme"
	}
	name := s.opt(optKey, def)
	if !themeDirPattern.MatchString(name) {
		return def
	}
	meta, err := readThemeMeta(filepath.Join(s.app.cfg.ThemeDir, name), name)
	if err != nil || meta.Type != kind {
		return def
	}
	return name
}

type themeListing struct {
	Dir          string
	Name         string
	Version      string
	Type         string
	Renderer     string
	ClientRender bool
	Description  string
}

func (s *reqState) discoverThemes(kind string) ([]themeListing, error) {
	entries, err := os.ReadDir(s.app.cfg.ThemeDir)
	if err != nil {
		return nil, err
	}
	out := []themeListing{}
	for _, e := range entries {
		if !e.IsDir() || !themeDirPattern.MatchString(e.Name()) {
			continue
		}
		meta, err := readThemeMeta(filepath.Join(s.app.cfg.ThemeDir, e.Name()), e.Name())
		if err != nil || (kind != "" && meta.Type != kind) {
			continue
		}
		out = append(out, themeListing{Dir: e.Name(), Name: meta.Name, Version: meta.Version, Type: meta.Type, Renderer: meta.Renderer, ClientRender: meta.ClientMode})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dir < out[j].Dir })
	return out, nil
}

func (a *App) adminThemeList(s *reqState) {
	if !s.requireCap("manage_themes") {
		return
	}
	themes, err := s.discoverThemes("")
	if err != nil {
		a.logError("discover themes failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	approvals := map[string]imgApprovalInfo{}
	for _, t := range themes {
		approvals[t.Dir] = s.imgApprovalInfo("theme", t.Dir)
	}
	a.renderAdmin(s, s.adminT("admin.menu.theme"), "theme_list", map[string]any{
		"themes": themes, "mediaApproval": approvals, "active": s.storedActiveTheme("front"), "activeAdmin": s.storedActiveTheme("admin"),
		"uploadLimitMB": archiveMaxBytes >> 20,
	})
}

func (a *App) adminThemeActivate(s *reqState) {
	if !s.requireCap("manage_themes") {
		return
	}
	if !s.confirmCurrentPassword(s.postPassword("current_password", 128)) {
		s.audit("template", "theme.activate", "fail", map[string]any{"reason": "password_confirmation_failed"})
		s.flashSet("error", s.adminT("admin.user.operator_pwd_required"))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	dir := s.inputText("dir", "", 64, fromPost)
	themes, _ := s.discoverThemes("")
	found := false
	name := ""
	renderer := ""
	themeType := ""
	for _, t := range themes {
		if t.Dir == dir {
			found = true
			name = t.Name
			renderer = t.Renderer
			themeType = t.Type
		}
	}
	if !themeDirPattern.MatchString(dir) || !found {
		s.audit("template", "theme.activate", "fail", map[string]any{"reason": "theme_not_found"})
		s.flashSet("error", s.adminT("admin.theme.not_found"))
	} else if themeType == "admin" && a.validateAdminTheme(filepath.Join(a.cfg.ThemeDir, dir)) != nil {
		s.audit("template", "theme.activate", "fail", map[string]any{"theme": dir, "reason": "security_component_missing"})
		s.flashSet("error", adminMsg(s, "admin.theme.security_component_missing", "后台主题缺少必需的安全组件，已拒绝启用。"))
	} else if themeType != "admin" && fileExists(filepath.Join(a.cfg.ThemeDir, dir, "renderer.wasm")) && func() bool {
		state := a.inspectPackageSignature("theme", dir, filepath.Join(a.cfg.ThemeDir, dir), s.signatureRequired())
		if acceptPackageSignature(state) {
			return false
		}
		s.audit("template", "theme.activate", "fail", map[string]any{"theme": dir, "reason": "signature_" + state.Reason})
		s.flashSet("error", signatureDeniedMessage(s, state, "该主题自带渲染扩展。"))
		return true
	}() {
	} else if s.inputInt("img_confirm", 0, fromPost) != 1 || !s.saveImgApproval("theme", dir, s.postPassword("img_token", 64), s.inputText("img_hosts_text", "", 12001, fromPost)) {
		s.audit("template", "theme.activate", "fail", map[string]any{"theme": dir, "reason": "media_confirmation_invalid"})
		s.flashSet("error", s.adminT("admin.media.invalid_or_changed"))
	} else {
		optKey := "active_theme"
		if themeType == "admin" {
			optKey = "active_admin_theme"
		}
		if err := s.setOption(optKey, dir); err != nil {
			a.logError("activate theme failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		// 主题启用同时确认当时渲染器二进制摘要；文件被替换后必须重新确认才会生效。
		if themeType != "admin" {
			themeDirPath := filepath.Join(a.cfg.ThemeDir, dir)
			approvalKey := "theme_renderer_approval_" + dir
			if fileExists(filepath.Join(themeDirPath, "renderer.wasm")) {
				if root, err := os.OpenRoot(themeDirPath); err == nil {
					raw, readErr := root.ReadFile("renderer.wasm")
					_ = root.Close()
					if readErr == nil && len(raw) > 0 && len(raw) <= 8<<20 {
						sum := sha256.Sum256(raw)
						_ = s.setOption(approvalKey, hex.EncodeToString(sum[:]))
					}
				}
			} else {
				_ = s.setOption(approvalKey, "")
			}
		}
		detail := map[string]any{"theme": dir}
		if renderer != "" && renderer != "default" {
			detail["renderer"] = renderer
		}
		s.audit("template", "theme.activate", "success", detail)
		s.flashSet("success", s.adminT("admin.theme.activated", name))
	}
	s.redirect(a.adminURL("theme/list"))
}

func (a *App) adminThemeDelete(s *reqState) {
	if !s.requireCap("manage_themes") {
		return
	}
	if !s.confirmCurrentPassword(s.postPassword("current_password", 128)) {
		s.audit("template", "theme.delete", "fail", map[string]any{"reason": "password_confirmation_failed"})
		s.flashSet("error", s.adminT("admin.user.operator_pwd_required"))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	dir := s.inputText("dir", "", 64, fromPost)
	if !themeDirPattern.MatchString(dir) || dir == "default" || dir == "admin-default" {
		s.flashSet("error", s.adminT("admin.theme.not_deletable"))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	if dir == s.storedActiveTheme("front") {
		s.flashSet("error", s.adminT("admin.theme.cannot_delete_active"))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	if dir == s.storedActiveTheme("admin") {
		s.flashSet("error", s.adminT("admin.theme.cannot_delete_active"))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	path := filepath.Join(a.cfg.ThemeDir, dir)
	isDir := false
	if root, err := os.OpenRoot(a.cfg.ThemeDir); err == nil {
		if st, err := root.Stat(dir); err == nil && st.IsDir() {
			isDir = true
		}
		_ = root.Close()
	}
	if isDir {
		if err := zip.RemoveDir(path); err != nil {
			a.logError("delete theme failed", err)
			s.flashSet("error", s.adminT("admin.theme.dir_missing"))
			s.redirect(a.adminURL("theme/list"))
			return
		}
		s.audit("template", "theme.delete", "success", map[string]any{"theme": dir})
		s.flashSet("success", s.adminT("admin.theme.deleted"))
	} else {
		s.flashSet("error", s.adminT("admin.theme.dir_missing"))
	}
	s.redirect(a.adminURL("theme/list"))
}

func loadThemeSchema(dir string) []themeSettingField {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil
	}
	defer root.Close()
	raw, err := root.ReadFile("settings.json")
	if err != nil || len(raw) > 65536 {
		return nil
	}
	var parsed map[string]map[string]any
	if json.Unmarshal(raw, &parsed) != nil {
		return nil
	}
	keys := make([]string, 0, len(parsed))
	for k := range parsed {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []themeSettingField{}
	for _, key := range keys {
		def := parsed[key]
		if def == nil || !settingKeyPattern.MatchString(key) {
			continue
		}
		typ, _ := def["type"].(string)
		if typ == "" {
			typ = "text"
		}
		if typ != "text" && typ != "textarea" && typ != "checkbox" && typ != "select" {
			continue
		}
		field := themeSettingField{Key: key, Type: typ, Label: stringValue(def["label"]), Hint: stringValue(def["hint"]), Default: stringValue(def["default"])}
		if field.Label == "" {
			field.Label = key
		}
		field.Label = truncateRunes(field.Label, 100)
		field.Hint = truncateRunes(field.Hint, 255)
		field.Default = truncateRunes(field.Default, 500)
		maxLen := 255
		if v, ok := def["maxlength"].(float64); ok {
			maxLen = int(v)
		}
		field.MaxLength = clampInt(maxLen, 1, 500)
		if typ == "select" {
			opts, _ := def["options"].(map[string]any)
			keys := make([]string, 0, len(opts))
			for k := range opts {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if settingOptionPattern.MatchString(k) {
					field.Options = append(field.Options, themeSettingOption{Value: k, Label: truncateRunes(stringValue(opts[k]), 100)})
				}
			}
			if len(field.Options) == 0 {
				continue
			}
		}
		out = append(out, field)
	}
	return out
}

func (s *reqState) themeSettingsFor(dir string) map[string]string {
	values := map[string]string{}
	raw := s.opt("theme_settings_"+dir, "")
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &values)
	}
	return values
}

func (a *App) adminThemeSetting(s *reqState) {
	if !s.requireCap("manage_themes") {
		return
	}
	dir := s.inputText("dir", "", 64, fromGet)
	themes, _ := s.discoverThemes("front")
	name := ""
	for _, t := range themes {
		if t.Dir == dir {
			name = t.Name
		}
	}
	if name == "" {
		s.flashSet("error", s.adminT("admin.theme.not_found"))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	schema := loadThemeSchema(filepath.Join(a.cfg.ThemeDir, dir))
	settings := s.themeSettingsFor(dir)
	values := map[string]string{}
	for _, f := range schema {
		if v, ok := settings[f.Key]; ok {
			values[f.Key] = v
		} else {
			values[f.Key] = f.Default
		}
	}
	a.renderAdmin(s, s.adminT("admin.theme.setting_page"), "theme_setting", map[string]any{
		"dir": dir, "name": name, "schema": schema, "settings": settings, "values": values,
	})
}

func (a *App) adminThemeSettingSave(s *reqState) {
	if !s.requireCap("manage_themes") {
		return
	}
	dir := s.inputText("dir", "", 64, fromPost)
	themes, _ := s.discoverThemes("front")
	found := false
	for _, t := range themes {
		if t.Dir == dir {
			found = true
		}
	}
	if !found {
		s.flashSet("error", s.adminT("admin.theme.not_found"))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	schema := loadThemeSchema(filepath.Join(a.cfg.ThemeDir, dir))
	settings := map[string]string{}
	for _, f := range schema {
		switch f.Type {
		case "textarea":
			settings[f.Key] = s.inputLongText(f.Key, f.Default, 200000)
		case "checkbox":
			if s.inputInt(f.Key, 0, fromPost) == 1 {
				settings[f.Key] = "1"
			} else {
				settings[f.Key] = "0"
			}
		case "select":
			allowed := make([]string, 0, len(f.Options))
			for _, o := range f.Options {
				allowed = append(allowed, o.Value)
			}
			settings[f.Key] = s.inputEnum(f.Key, allowed, f.Default, fromPost)
		default:
			settings[f.Key] = s.inputText(f.Key, f.Default, f.MaxLength, fromPost)
		}
	}
	raw, _ := json.Marshal(settings)
	if err := s.setOption("theme_settings_"+dir, string(raw)); err != nil {
		a.logError("save theme settings failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	delete(s.cache, "themeSettings")
	s.audit("template", "theme.setting", "success", map[string]any{"theme": dir})
	s.flashSet("success", s.adminT("admin.theme.setting_saved"))
	s.redirect(a.adminURL("theme/setting&dir=" + url.QueryEscape(dir)))
}

func themeAllowedExt() map[string]bool {
	return map[string]bool{
		".json": true, ".wasm": true, ".md": true, ".txt": true, ".sig": true,
		".html": true, ".htm": true, ".css": true, ".js": true, ".mjs": true, ".map": true,
		".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".svg": true, ".ico": true,
		".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	}
}

func zipErrorText(s *reqState, err error) string {
	code := "zip_extract_failed"
	switch {
	case errors.Is(err, zip.ErrArchiveTooLarge), errors.Is(err, zip.ErrEntryTooLarge), errors.Is(err, zip.ErrTotalTooLarge):
		code = "zip_too_large"
	case errors.Is(err, zip.ErrIllegalPath), errors.Is(err, zip.ErrInvalidPath):
		code = "zip_illegal_path"
	case errors.Is(err, zip.ErrExtensionDenied), errors.Is(err, zip.ErrEntryTypeDenied):
		code = "zip_entry_denied"
	case errors.Is(err, zip.ErrMissingRequiredFile):
		code = "zip_missing_required"
	case errors.Is(err, zip.ErrBackupFailed):
		code = "backup_failed"
	case errors.Is(err, zip.ErrSwapFailed):
		code = "swap_failed"
	case errors.Is(err, zip.ErrDestCreateFailed):
		code = "dest_create_failed"
	}
	if text := s.adminT("admin.zipsafe." + code); text != "admin.zipsafe."+code {
		return text
	}
	return s.adminT("admin.zipsafe.zip_extract_failed")
}

func (a *App) adminThemeUpload(s *reqState) {
	if !s.requireCap("manage_themes") {
		return
	}
	if !s.confirmCurrentPassword(s.postPassword("current_password", 128)) {
		s.audit("template", "theme.upload", "fail", map[string]any{"reason": "password_confirmation_failed"})
		s.flashSet("error", s.adminT("admin.user.operator_pwd_required"))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	file, header, err := s.r.FormFile("theme_zip")
	if err != nil || header == nil {
		s.flashSet("error", s.adminT("admin.theme.zip_required"))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	defer file.Close()
	name := strings.ToLower(header.Filename)
	if !strings.HasSuffix(name, ".zip") {
		s.flashSet("error", s.adminT("admin.zipsafe.zip_ext_only"))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	if header.Size > archiveMaxBytes {
		s.flashSet("error", s.adminT("admin.zipsafe.zip_too_large", archiveMaxBytes>>20))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, archiveMaxBytes+1))
	if err != nil || len(data) == 0 {
		s.flashSet("error", s.adminT("admin.zipsafe.zip_open_failed"))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	if len(data) > archiveMaxBytes {
		s.flashSet("error", s.adminT("admin.zipsafe.zip_too_large", archiveMaxBytes>>20))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	target := regexp.MustCompile(`[^a-z0-9_-]`).ReplaceAllString(strings.TrimSuffix(name, ".zip"), "")
	if len(target) > 64 {
		target = target[:64]
	}
	if target == "" || target == "default" || target == "admin-default" {
		s.flashSet("error", s.adminT("admin.theme.dir_invalid"))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	dest := filepath.Join(a.cfg.ThemeDir, target)
	isUpdate := false
	if root, err := os.OpenRoot(a.cfg.ThemeDir); err == nil {
		if st, err := root.Stat(target); err == nil && st.IsDir() {
			isUpdate = true
		}
		_ = root.Close()
	}
	action := "theme.upload"
	if isUpdate {
		action = "theme.update"
	}
	if isUpdate && (target == s.storedActiveTheme("front") || target == s.storedActiveTheme("admin")) {
		s.audit("template", action, "fail", map[string]any{"theme": target, "reason": "active_theme"})
		s.flashSet("error", s.adminT("admin.theme.no_overwrite_active"))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	tmp, err := zip.ExtractToTemp(data, a.cfg.ThemeDir, zip.Options{
		MaxEntries: 1024, MaxEntryBytes: 8 << 20, MaxTotalBytes: 40 << 20, MaxCompressedBytes: archiveMaxBytes,
		MaxCompressionRatio: 200, MaxPathLength: 200, MaxPathDepth: 12, AllowedExt: themeAllowedExt(), RequireFile: "theme.json",
	})
	if err != nil {
		a.logError("theme archive rejected", err)
		s.audit("template", action, "fail", map[string]any{"theme": target, "reason": "archive_invalid"})
		s.flashSet("error", zipErrorText(s, err))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	cleanup := func() {
		if tmp != "" {
			_ = zip.RemoveDir(tmp)
		}
	}
	meta, err := readThemeMeta(tmp, target)
	if err != nil || (meta.Type != "front" && meta.Type != "admin") || meta.Slug != target {
		cleanup()
		s.audit("template", action, "fail", map[string]any{"theme": target, "reason": "meta_invalid"})
		s.flashSet("error", s.adminT("admin.theme.zip_no_style"))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	if meta.Type == "front" && fileExists(filepath.Join(tmp, "renderer.wasm")) {
		state := a.inspectPackageSignature("theme", target, tmp, s.signatureRequired())
		if !acceptPackageSignature(state) {
			cleanup()
			s.audit("template", action, "fail", map[string]any{"theme": target, "reason": "signature_" + state.Reason})
			s.flashSet("error", signatureDeniedMessage(s, state, "该主题包自带渲染扩展。"))
			s.redirect(a.adminURL("theme/list"))
			return
		}
	}
	if meta.Type == "admin" {
		if err := a.validateAdminTheme(tmp); err != nil {
			cleanup()
			s.audit("template", action, "fail", map[string]any{"theme": target, "reason": "security_component_missing"})
			s.flashSet("error", adminMsg(s, "admin.theme.security_component_missing", "后台主题缺少必需的安全组件，已拒绝启用：%s", err.Error()))
			s.redirect(a.adminURL("theme/list"))
			return
		}
	}
	if isUpdate {
		oldMeta, err := readThemeMeta(dest, target)
		if err == nil && oldMeta.Name != "" && meta.Name != "" && oldMeta.Name != meta.Name {
			cleanup()
			s.audit("template", action, "fail", map[string]any{"theme": target, "reason": "name_mismatch"})
			s.flashSet("error", s.adminT("admin.theme.name_mismatch"))
			s.redirect(a.adminURL("theme/list"))
			return
		}
	}
	if err := zip.SwapIn(tmp, dest); err != nil {
		cleanup()
		s.audit("template", action, "fail", map[string]any{"theme": target, "reason": "swap_failed"})
		s.flashSet("error", s.adminT("admin.zipsafe.swap_failed"))
		s.redirect(a.adminURL("theme/list"))
		return
	}
	s.audit("template", action, "success", map[string]any{"theme": target, "version": meta.Version})
	if isUpdate {
		s.flashSet("success", s.adminT("admin.theme.updated", target))
	} else {
		s.flashSet("success", s.adminT("admin.theme.uploaded", target))
	}
	s.redirect(a.adminURL("theme/list"))
}
