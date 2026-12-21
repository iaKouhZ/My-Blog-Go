package app

import (
	"encoding/json"
	"fmt"
	stdhtml "html"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"myblog/internal/zip"
)

type pluginListing struct {
	Slug        string
	Name        string
	Description string
	Version     string
	Author      string
	Runtime     string
	Builtin     bool
	Active      bool
	HasSettings bool
}

var pluginSlugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// pluginUploadAllowedExt 是插件上传 zip 允许的普通文件扩展名白名单；
// 允许插件自带 .css/.js 静态资源，服务端可执行类型（.html/.php 等）一律拒绝。
var pluginUploadAllowedExt = map[string]bool{
	".json": true, ".lua": true, ".wasm": true, ".md": true, ".sig": true, ".css": true, ".js": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".svg": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
}

const pluginConfigInvalidValueMessage = "配置值不合法或超过约 0.004 MB，请检查后重试。"

func pluginDir(s *reqState, slug string) string {
	if !pluginSlugPattern.MatchString(slug) {
		return ""
	}
	return filepath.Join(s.app.cfg.PluginDir, slug)
}

// readRootedFile 在 dir 边界内读取固定名称文件，避免拼接路径或符号链接逃逸目录。
func readRootedFile(dir, name string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(name)
}

func (a *App) discoverPlugins(s *reqState) []pluginListing {
	active := map[string]bool{}
	for _, slug := range a.activePlugins(s.ctx) {
		active[slug] = true
	}
	out := []pluginListing{}
	builtinSettings := map[string]bool{"smtp-mailer": true, "aliyun-sms": true, "qq-login": true}
	for slug, m := range a.builtinModules {
		out = append(out, pluginListing{Slug: slug, Name: m.Name, Description: m.Description, Version: m.Version, Author: "Blog Team", Runtime: "L1", Builtin: true, Active: active[slug], HasSettings: builtinSettings[slug]})
	}
	entries, _ := os.ReadDir(a.cfg.PluginDir)
	for _, e := range entries {
		if !e.IsDir() || !pluginSlugPattern.MatchString(e.Name()) {
			continue
		}
		if _, exists := a.builtinModules[e.Name()]; exists {
			continue
		}
		dir := filepath.Join(a.cfg.PluginDir, e.Name())
		raw, err := readRootedFile(dir, "plugin.json")
		if err != nil || len(raw) > 65536 {
			continue
		}
		var manifest map[string]any
		if json.Unmarshal(raw, &manifest) != nil {
			continue
		}
		slug, _ := manifest["slug"].(string)
		if slug != e.Name() {
			continue
		}
		runtime := "L2"
		if _, err := os.Stat(filepath.Join(dir, "main.lua")); err != nil {
			if _, err2 := os.Stat(filepath.Join(dir, "plugin.wasm")); err2 == nil {
				runtime = "L3"
			} else if _, err3 := os.Stat(filepath.Join(dir, "main.wasm")); err3 == nil {
				runtime = "L3"
			} else {
				continue
			}
		}
		name, _ := manifest["name"].(string)
		if name == "" {
			name, _ = manifest["title"].(string)
		}
		if name == "" {
			name = slug
		}
		desc, _ := manifest["description"].(string)
		version, _ := manifest["version"].(string)
		author, _ := manifest["author"].(string)
		_, hasSettings := a.dynamicPluginDefaults(slug)
		out = append(out, pluginListing{Slug: slug, Name: name, Description: desc, Version: version, Author: author, Runtime: runtime, Active: active[slug], HasSettings: hasSettings})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slug < out[j].Slug })
	return out
}

func (a *App) adminPluginList(s *reqState) {
	if !s.requireCap("manage_plugins") {
		return
	}
	plugins := a.discoverPlugins(s)
	approvals := map[string]imgApprovalInfo{}
	wasmGrants := map[string]wasmGrantInfo{}
	signatureStates := map[string]packageSignatureState{}
	for _, p := range plugins {
		approvals[p.Slug] = s.imgApprovalInfo("plugin", p.Slug)
		if p.Runtime == "L3" {
			wasmGrants[p.Slug] = s.wasmInfo(p.Slug)
			if dir := pluginDir(s, p.Slug); dir != "" {
				signatureStates[p.Slug] = a.inspectPackageSignature("plugin", p.Slug, dir, s.signatureRequired())
			}
		}
	}
	orphans := a.orphanSlugs(s)
	a.renderAdmin(s, s.adminT("admin.menu.plugin"), "plugin_list", map[string]any{
		"plugins": plugins, "mediaApproval": approvals, "wasmGrants": wasmGrants, "signatures": signatureStates,
		"signatureRequired": s.signatureRequired(), "orphans": orphans, "uploadLimitMB": archiveMaxBytes >> 20,
	})
}

func (a *App) orphanSlugs(s *reqState) []string {
	candidates := map[string]bool{}
	rows, err := a.db.Query("plugin_data").Select(s.ctx, "plugin")
	if err != nil {
		a.logError("orphan plugin_data scan failed", err)
	}
	for _, r := range rows {
		slug := r.Str("plugin")
		if !strings.HasPrefix(slug, "__") {
			candidates[slug] = true
		}
	}
	optRows, err := a.db.Query("options").Where("option_key", "LIKE", `plugin\_%`).Select(s.ctx, "option_key")
	if err != nil {
		a.logError("orphan options scan failed", err)
	}
	for _, r := range optRows {
		key := r.Str("option_key")
		if key == "plugin_data_purge_at" {
			continue
		}
		rest := strings.TrimPrefix(key, "plugin_")
		if idx := strings.IndexByte(rest, '_'); idx > 0 {
			candidates[rest[:idx]] = true
		}
	}
	wasmRows, err := a.db.Query("options").Where("option_key", "LIKE", `wasm\_grants\_%`).Select(s.ctx, "option_key", "option_value")
	if err != nil {
		a.logError("orphan wasm grant scan failed", err)
	}
	for _, r := range wasmRows {
		slug := strings.TrimPrefix(r.Str("option_key"), "wasm_grants_")
		if !pluginSlugPattern.MatchString(slug) {
			// 长 slug 的键是哈希，需从授权记录还原，避免漏掉仅有授权记录的孤儿插件。
			var record wasmGrantRecord
			if json.Unmarshal([]byte(r.Str("option_value")), &record) == nil {
				slug = record.Slug
			}
		}
		if pluginSlugPattern.MatchString(slug) {
			candidates[slug] = true
		}
	}
	out := []string{}
	for slug := range candidates {
		if pluginSlugPattern.MatchString(slug) && !a.pluginExists(slug) {
			out = append(out, slug)
		}
	}
	sort.Strings(out)
	return out
}

func pluginSlugInput(s *reqState, scope inputScope) string {
	slug := s.inputText("slug", "", 64, scope)
	if !pluginSlugPattern.MatchString(slug) {
		return ""
	}
	return slug
}

func (a *App) adminPluginActivate(s *reqState) {
	if !s.requireCap("manage_plugins") {
		return
	}
	if !s.confirmCurrentPassword(s.postPassword("current_password", 128)) {
		s.audit("plugin", "plugin.activate", "fail", map[string]any{"reason": "password_confirmation_failed"})
		s.flashSet("error", s.adminT("admin.user.operator_pwd_required"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	slug := pluginSlugInput(s, fromPost)
	confirmed := s.inputInt("img_confirm", 0, fromPost) == 1
	token := s.postPassword("img_token", 64)
	text := s.inputText("img_hosts_text", "", 12001, fromPost)
	isWasm := slug != "" && a.isWasmDir(slug)
	wasmStorage := s.inputInt("cap_storage", 0, fromPost) == 1
	wasmClock := s.inputInt("cap_clock", 0, fromPost) == 1
	wasmHTTP := s.inputText("cap_http_hosts", "", 12000, fromPost)
	wasmExt := s.inputText("cap_ext_hosts", "", 12000, fromPost)
	wasmGrantValid := true
	if isWasm {
		_, wasmGrantValid = s.validateWasmGrant(slug, s.postPassword("cap_token", 64), wasmStorage, wasmClock, wasmHTTP, wasmExt)
	}
	var sigState packageSignatureState
	sigOK := true
	if isWasm {
		sigState = a.inspectPackageSignature("plugin", slug, pluginDir(s, slug), s.signatureRequired())
		sigOK = acceptPackageSignature(sigState)
	}
	if slug == "" || !confirmed || !sigOK || !wasmGrantValid || !s.saveImgApproval("plugin", slug, token, text) {
		reason := "media_confirmation_invalid"
		if slug != "" && confirmed && !sigOK {
			reason = "signature_" + sigState.Reason
		}
		s.audit("plugin", "plugin.activate", "fail", map[string]any{"slug": slug, "reason": reason})
		if slug != "" && confirmed && !sigOK {
			s.flashSet("error", signatureDeniedMessage(s, sigState, ""))
		} else {
			s.flashSet("error", s.adminT("admin.media.invalid_or_changed"))
		}
	} else if isWasm && !s.saveWasmGrant(slug, s.postPassword("cap_token", 64), wasmStorage, wasmClock, wasmHTTP, wasmExt) {
		s.audit("plugin", "plugin.activate", "fail", map[string]any{"slug": slug, "reason": "capability_grant_failed"})
		s.flashSet("error", s.adminT("admin.media.invalid_or_changed"))
	} else if !a.pluginExists(slug) {
		s.audit("plugin", "plugin.activate", "fail", map[string]any{"slug": slug, "reason": "activate_failed"})
		s.flashSet("error", s.adminT("admin.plugin.activate_failed"))
	} else {
		active := a.activePlugins(s.ctx)
		if !containsString(active, slug) {
			if err := a.seedPluginDefaults(s.ctx, slug); err != nil {
				a.logError("seed plugin defaults failed", err)
				s.audit("plugin", "plugin.activate", "fail", map[string]any{"slug": slug, "reason": "seed_defaults_failed"})
				s.flashSet("error", s.adminT("admin.plugin.activate_failed"))
				s.redirect(a.adminURL("plugin/list"))
				return
			}
			active = append(active, slug)
			encoded, _ := json.Marshal(active)
			if err := s.setOption("active_plugins", string(encoded)); err != nil {
				a.logError("activate plugin failed", err)
				a.writeInternalError(s.w, s.r)
				return
			}
			if err := a.startRuntimePlugin(s, slug); err != nil {
				// 运行时加载失败必须回滚启用状态，不能留下“已启用但不工作”的插件。
				rollback := removeString(active, slug)
				encoded, _ := json.Marshal(rollback)
				if rbErr := s.setOption("active_plugins", string(encoded)); rbErr != nil {
					a.logError("plugin activation rollback failed", rbErr)
				}
				a.logError("plugin runtime load failed", err)
				s.audit("plugin", "plugin.activate", "fail", map[string]any{"slug": slug, "reason": "runtime_load_failed"})
				s.flashSet("error", s.adminT("admin.plugin.activate_failed"))
				s.redirect(a.adminURL("plugin/list"))
				return
			}
			a.registerModuleHooks(slug)
		} else if isWasm {
			// 已启用的 Wasm 插件重新授权后必须重建运行时，才能让新的能力子集立即生效。
			if a.bus != nil {
				a.bus.RemoveOwner(slug)
			}
			a.stopRuntimePlugin(slug)
			if err := a.startRuntimePlugin(s, slug); err != nil {
				rollback := removeString(active, slug)
				encoded, _ := json.Marshal(rollback)
				if rbErr := s.setOption("active_plugins", string(encoded)); rbErr != nil {
					a.logError("plugin reload rollback failed", rbErr)
				}
				a.logError("plugin runtime reload failed", err)
				s.audit("plugin", "plugin.activate", "fail", map[string]any{"slug": slug, "reason": "runtime_load_failed"})
				s.flashSet("error", s.adminT("admin.plugin.activate_failed"))
				s.redirect(a.adminURL("plugin/list"))
				return
			}
		}
		s.audit("plugin", "plugin.media_approval", "success", map[string]any{"slug": slug})
		s.audit("plugin", "plugin.activate", "success", map[string]any{"slug": slug})
		s.flashSet("success", s.adminT("admin.plugin.activated"))
	}
	s.redirect(a.adminURL("plugin/list"))
}

func removeString(list []string, item string) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		if v != item {
			out = append(out, v)
		}
	}
	return out
}

func (a *App) adminPluginDeactivate(s *reqState) {
	if !s.requireCap("manage_plugins") {
		return
	}
	slug := pluginSlugInput(s, fromPost)
	active := a.activePlugins(s.ctx)
	if slug == "" || !containsString(active, slug) {
		s.flashSet("error", s.adminT("admin.plugin.deactivate_failed"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	next := removeString(active, slug)
	encoded, _ := json.Marshal(next)
	if err := s.setOption("active_plugins", string(encoded)); err != nil {
		a.logError("deactivate plugin failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	if a.bus != nil {
		a.bus.RemoveOwner(slug)
	}
	a.stopRuntimePlugin(slug)
	s.audit("plugin", "plugin.deactivate", "success", map[string]any{"slug": slug})
	s.flashSet("success", s.adminT("admin.plugin.deactivated"))
	s.redirect(a.adminURL("plugin/list"))
}

func (a *App) cleanupPluginData(s *reqState, slug string) {
	if !pluginSlugPattern.MatchString(slug) {
		return
	}
	if _, err := a.db.Query("options").Where("option_key", "LIKE", `plugin\_`+slug+`\_%`).Delete(s.ctx); err != nil {
		a.logError("cleanup plugin options failed", err)
	}
	// 覆盖派生键：Wasm 能力授权、图片审批快照与主机选择（兼容 legacy plugin_<slug>_img_hosts）。
	derived := map[string]bool{
		a.wasmGrantKey(slug):              true,
		s.imgSelectionKey("plugin", slug): true,
		imgApprovalKey("plugin", slug):    true,
	}
	for key := range derived {
		if _, err := a.db.Query("options").Where("option_key", "=", key).Delete(s.ctx); err != nil {
			a.logError("cleanup derived plugin option failed key="+key, err)
		}
		delete(s.opts, key)
	}
	if _, err := a.db.Query("plugin_data").Where("plugin", "=", slug).Delete(s.ctx); err != nil {
		a.logError("cleanup plugin data failed", err)
	}
	prefix := "plugin_" + slug + "_"
	for k := range s.opts {
		if strings.HasPrefix(k, prefix) {
			delete(s.opts, k)
		}
	}
}

func (a *App) adminPluginCleanupOrphan(s *reqState) {
	if !s.requireCap("manage_plugins") {
		return
	}
	if !s.confirmCurrentPassword(s.postPassword("current_password", 128)) {
		s.audit("plugin", "plugin.orphan_cleanup", "fail", map[string]any{"reason": "password_confirmation_failed"})
		s.flashSet("error", s.adminT("admin.user.operator_pwd_required"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	slug := pluginSlugInput(s, fromPost)
	if slug == "" || a.pluginExists(slug) {
		s.flashSet("error", s.adminT("admin.plugin.orphan_none"))
	} else {
		a.cleanupPluginData(s, slug)
		s.audit("plugin", "plugin.orphan_cleanup", "success", map[string]any{"slug": slug})
		s.flashSet("success", s.adminT("admin.plugin.orphan_cleaned", slug))
	}
	s.redirect(a.adminURL("plugin/list"))
}

func (a *App) adminPluginUninstall(s *reqState) {
	if !s.requireCap("manage_plugins") {
		return
	}
	if !s.confirmCurrentPassword(s.postPassword("current_password", 128)) {
		s.audit("plugin", "plugin.uninstall", "fail", map[string]any{"reason": "password_confirmation_failed"})
		s.flashSet("error", s.adminT("admin.user.operator_pwd_required"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	slug := pluginSlugInput(s, fromPost)
	if slug == "" || !pluginSlugPattern.MatchString(slug) {
		s.flashSet("error", s.adminT("admin.plugin.uninstall_failed"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	if _, builtin := a.builtinModules[slug]; builtin {
		// L1 模块编译进二进制，卸载动作只能禁用并保留可再启用的配置。
		s.flashSet("error", adminMsg(s, "admin.plugin.builtin_not_uninstallable", "L1 内置模块编译进二进制，不能卸载；可将其禁用。"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	dir := pluginDir(s, slug)
	if dir == "" {
		s.flashSet("error", s.adminT("admin.plugin.uninstall_failed"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		s.flashSet("error", s.adminT("admin.plugin.uninstall_failed"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	active := a.activePlugins(s.ctx)
	if containsString(active, slug) {
		next := removeString(active, slug)
		encoded, _ := json.Marshal(next)
		if err := s.setOption("active_plugins", string(encoded)); err != nil {
			a.logError("uninstall deactivate plugin failed", err)
			s.audit("plugin", "plugin.uninstall", "fail", map[string]any{"slug": slug, "reason": "deactivate_failed"})
			s.flashSet("error", s.adminT("admin.plugin.uninstall_failed"))
			s.redirect(a.adminURL("plugin/list"))
			return
		}
		if a.bus != nil {
			a.bus.RemoveOwner(slug)
		}
		a.stopRuntimePlugin(slug)
	}
	if err := zip.RemoveDir(dir); err != nil {
		a.logError("remove plugin directory failed", err)
		s.flashSet("error", s.adminT("admin.plugin.uninstall_failed"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	a.cleanupPluginData(s, slug)
	s.audit("plugin", "plugin.uninstall", "success", map[string]any{"slug": slug})
	s.flashSet("success", s.adminT("admin.plugin.uninstalled"))
	s.redirect(a.adminURL("plugin/list"))
}

func (a *App) adminPluginUpload(s *reqState) {
	if !s.requireCap("manage_plugins") {
		return
	}
	if !s.confirmCurrentPassword(s.postPassword("current_password", 128)) {
		s.audit("plugin", "plugin.upload", "fail", map[string]any{"reason": "password_confirmation_failed"})
		s.flashSet("error", s.adminT("admin.user.operator_pwd_required"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	file, header, err := s.r.FormFile("plugin_zip")
	if err != nil || header == nil {
		s.flashSet("error", s.adminT("admin.plugin.zip_required"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	defer file.Close()
	name := strings.ToLower(header.Filename)
	if !strings.HasSuffix(name, ".zip") {
		s.flashSet("error", s.adminT("admin.zipsafe.zip_ext_only"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	if header.Size > archiveMaxBytes || header.Size <= 0 {
		s.flashSet("error", s.adminT("admin.zipsafe.zip_too_large", archiveMaxBytes>>20))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, archiveMaxBytes+1))
	if err != nil || len(data) == 0 || len(data) > archiveMaxBytes {
		s.flashSet("error", s.adminT("admin.zipsafe.zip_too_large", archiveMaxBytes>>20))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	allowed := pluginUploadAllowedExt
	tmp, err := zip.ExtractToTemp(data, a.cfg.PluginDir, zip.Options{
		MaxEntries: 256, MaxEntryBytes: 8 << 20, MaxTotalBytes: 32 << 20, MaxCompressedBytes: archiveMaxBytes,
		MaxCompressionRatio: 200, MaxPathLength: 200, MaxPathDepth: 10, AllowedExt: allowed, RequireFiles: []string{"plugin.json"},
	})
	if err != nil {
		a.logError("plugin archive rejected", err)
		s.audit("plugin", "plugin.upload", "fail", map[string]any{"reason": "archive_invalid"})
		s.flashSet("error", zipErrorText(s, err))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	cleanup := func() {
		if tmp != "" {
			_ = zip.RemoveDir(tmp)
		}
	}
	raw, err := readRootedFile(tmp, "plugin.json")
	if err != nil || len(raw) > 65536 {
		cleanup()
		s.audit("plugin", "plugin.upload", "fail", map[string]any{"reason": "main_file_missing"})
		s.flashSet("error", s.adminT("admin.plugin.main_file_invalid"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	var manifest map[string]any
	if json.Unmarshal(raw, &manifest) != nil {
		cleanup()
		s.flashSet("error", s.adminT("admin.plugin.main_file_invalid"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	slug, _ := manifest["slug"].(string)
	if !pluginSlugPattern.MatchString(slug) {
		cleanup()
		s.audit("plugin", "plugin.upload", "fail", map[string]any{"reason": "invalid_slug"})
		s.flashSet("error", s.adminT("admin.plugin.main_file_invalid"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	if _, builtin := a.builtinModules[slug]; builtin {
		cleanup()
		s.audit("plugin", "plugin.update", "fail", map[string]any{"plugin": slug, "reason": "builtin_not_overwritable"})
		s.flashSet("error", s.adminT("admin.plugin.name_mismatch"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	isLua := fileExists(filepath.Join(tmp, "main.lua"))
	isWasm := fileExists(filepath.Join(tmp, "plugin.wasm")) || fileExists(filepath.Join(tmp, "main.wasm"))
	if !isLua && !isWasm {
		cleanup()
		s.audit("plugin", "plugin.upload", "fail", map[string]any{"reason": "main_file_missing"})
		s.flashSet("error", s.adminT("admin.plugin.main_file_invalid"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	if isLua {
		if _, ok := manifest["hooks"].([]any); !ok {
			cleanup()
			s.flashSet("error", s.adminT("admin.plugin.main_file_invalid"))
			s.redirect(a.adminURL("plugin/list"))
			return
		}
	}
	if isWasm {
		sigState := a.inspectPackageSignature("plugin", slug, tmp, s.signatureRequired())
		if !acceptPackageSignature(sigState) {
			cleanup()
			s.audit("plugin", "plugin.upload", "fail", map[string]any{"plugin": slug, "reason": "signature_" + sigState.Reason})
			s.flashSet("error", signatureDeniedMessage(s, sigState, ""))
			s.redirect(a.adminURL("plugin/list"))
			return
		}
	}
	dest := filepath.Join(a.cfg.PluginDir, slug)
	isUpdate := false
	if st, err := os.Stat(dest); err == nil && st.IsDir() {
		isUpdate = true
	}
	if isUpdate && a.isPluginActiveIn(slug, s.optJSONStrings("active_plugins")) {
		cleanup()
		s.audit("plugin", "plugin.update", "fail", map[string]any{"plugin": slug, "reason": "active_plugin"})
		s.flashSet("error", adminMsg(s, "admin.plugin.no_overwrite_active", "启用中的插件不可覆盖更新，请先禁用后再上传。"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	if err := zip.SwapIn(tmp, dest); err != nil {
		cleanup()
		a.logError("plugin swap failed", err)
		s.flashSet("error", s.adminT("admin.zipsafe.swap_failed"))
		s.redirect(a.adminURL("plugin/list"))
		return
	}
	action := "plugin.upload"
	if isUpdate {
		action = "plugin.update"
	}
	version, _ := manifest["version"].(string)
	s.audit("plugin", action, "success", map[string]any{"plugin": slug, "version": version})
	if isUpdate {
		s.flashSet("success", s.adminT("admin.plugin.updated", slug))
	} else {
		s.flashSet("success", s.adminT("admin.plugin.uploaded", slug))
	}
	s.redirect(a.adminURL("plugin/list"))
}

func fileExists(path string) bool {
	base := filepath.Base(path)
	if base == "." || base == ".." || !filepath.IsLocal(base) {
		return false
	}
	// 把检查范围限定在父目录内，避免路径片段或符号链接指向目录之外。
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return false
	}
	defer root.Close()
	st, err := root.Stat(base)
	return err == nil && !st.IsDir()
}

func (a *App) isPluginActiveIn(slug string, list []string) bool {
	return containsString(list, slug)
}

func (a *App) adminPluginPage(s *reqState) {
	if !s.requireCap("manage_plugins") {
		return
	}
	slug := pluginSlugInput(s, fromGet)
	if slug == "" || !s.isPluginActive(slug) {
		a.adminForbidden(s, "plugin page not available")
		return
	}
	if s.r.Method == http.MethodPost {
		action := ""
		switch slug {
		case "smtp-mailer":
			action = "smtp.config"
			if s.inputEnum("op", []string{"save", "test"}, "save", fromPost) == "test" {
				action = "smtp.test"
			}
		case "aliyun-sms":
			action = "aliyun-sms.config"
		case "qq-login":
			action = "qq-login.save"
		}
		if action != "" && !s.confirmCurrentPassword(s.postPassword("current_password", 128)) {
			s.audit("plugin", action, "fail", map[string]any{"reason": "password_confirmation_failed"})
			s.flashSet("error", s.adminT("admin.user.operator_pwd_required"))
			s.redirect(a.adminURL("plugin/page&slug=" + slug))
			return
		}
	}
	title := ""
	inner := ""
	switch slug {
	case "smtp-mailer":
		title = pluginSmtpT(s, "page_title")
		inner = a.pluginPageSMTP(s)
	case "aliyun-sms":
		title = "阿里云短信设置"
		inner = a.pluginPageAliyun(s)
	case "qq-login":
		title = "QQ登录"
		inner = a.pluginPageQQ(s)
	default:
		defaults, ok := a.dynamicPluginDefaults(slug)
		if !ok {
			a.adminForbidden(s, "plugin page not registered")
			return
		}
		for _, p := range a.discoverPlugins(s) {
			if p.Slug == slug {
				title = p.Name
				break
			}
		}
		if title == "" {
			title = slug
		}
		inner = a.pluginPageDynamic(s, slug, defaults)
	}
	if s.cache["pluginWriteFailed"] != nil {
		return
	}
	a.renderAdmin(s, title, "plugin_page", map[string]any{"contentHtml": inner, "slug": slug})
}

// pluginPageDynamic 是内核为动态插件生成的白名单键值配置页；插件不能注入后台 HTML。
func (a *App) pluginPageDynamic(s *reqState, slug string, defaults map[string]string) string {
	pageURL := a.adminURL("plugin/page&slug=" + slug)
	msg := ""
	if s.r.Method == http.MethodPost {
		if !s.confirmCurrentPassword(s.postPassword("current_password", 128)) {
			s.audit("plugin", slug+".config", "fail", map[string]any{"result": "fail", "reason": "password_confirmation_failed"})
			s.flashSet("error", s.adminT("admin.user.operator_pwd_required"))
			s.redirect(pageURL)
			return ""
		}
		keys := make([]string, 0, len(defaults))
		for key := range defaults {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		values := map[string]string{}
		valid := true
		for _, key := range keys {
			val, ok := s.postRaw("option_"+key, 4096)
			if !ok || strings.ContainsRune(val, 0) {
				valid = false
				break
			}
			values[key] = val
		}
		if !valid {
			s.audit("plugin", slug+".config", "fail", map[string]any{"result": "fail", "reason": "invalid_value"})
			s.flashSet("error", pluginConfigInvalidValueMessage)
			s.redirect(pageURL)
			return ""
		}
		for _, key := range keys {
			if err := a.pluginDataSet(s.ctx, slug, "global", 0, key, values[key], 0); err != nil {
				a.logError("save dynamic plugin config failed", err)
				s.audit("plugin", slug+".config", "fail", map[string]any{"result": "fail", "reason": "storage_write_failed"})
				s.flashSet("error", "插件配置保存失败，请稍后重试。")
				s.redirect(pageURL)
				return ""
			}
		}
		s.audit("plugin", slug+".config", "success", map[string]any{"result": "success", "keys": keys})
		if a.bus != nil {
			a.bus.RemoveOwner(slug)
		}
		a.stopRuntimePlugin(slug)
		if err := a.startRuntimePlugin(s, slug); err != nil {
			a.logError("reload dynamic plugin after config change failed", err)
			activeNext := removeString(a.activePlugins(s.ctx), slug)
			encoded, _ := json.Marshal(activeNext)
			if rbErr := s.setOption("active_plugins", string(encoded)); rbErr != nil {
				a.logError("dynamic plugin reload rollback failed", rbErr)
			}
			s.audit("plugin", slug+".reload", "fail", map[string]any{"result": "fail", "reason": "runtime_load_failed"})
			msg = `<div class="ui-flash ui-flash-error" role="alert"><i class="layui-icon layui-icon-close-fill"></i><span>配置已保存，但运行时重新加载失败，插件已自动禁用。</span><button type="button" class="ui-flash-close" aria-label="关闭">×</button></div>`
		} else {
			msg = `<div class="ui-flash ui-flash-success" role="status"><i class="layui-icon layui-icon-ok-circle"></i><span>插件配置已保存并重新加载运行时。</span><button type="button" class="ui-flash-close" aria-label="关闭">×</button></div>`
		}
	}
	keys := make([]string, 0, len(defaults))
	for key := range defaults {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	esc := stdhtml.EscapeString
	var b strings.Builder
	b.WriteString(msg)
	b.WriteString(`<form method="post" action="` + esc(pageURL) + `" class="layui-form admin-form" data-confirm-password>` + string(csrfField(s)))
	for _, key := range keys {
		current, err := a.pluginDataGet(s.ctx, slug, "global", 0, key)
		if err != nil {
			a.logError("read dynamic plugin config failed", err)
			current = defaults[key]
		}
		if current == "" {
			current = defaults[key]
		}
		// 已明确保存为空串时 pluginDataGet 无法与缺失区分；直接查当前值优先用于显示。
		if row, rerr := a.db.Query("plugin_data").Where("plugin", "=", slug).Where("scope", "=", "global").Where("user_id", "=", 0).Where("data_key", "=", key).First(s.ctx, "data_value"); rerr == nil && row != nil {
			current = row.Str("data_value")
		}
		b.WriteString(`<div class="layui-form-item"><label class="layui-form-label" for="plugin_opt_` + key + `">` + esc(key) + `</label><div class="layui-input-block"><input class="layui-input" type="text" id="plugin_opt_` + key + `" name="option_` + key + `" maxlength="4096" value="` + esc(current) + `" autocomplete="off"></div></div>`)
	}
	b.WriteString(`<div class="form-actions"><button class="layui-btn" type="submit"><i class="layui-icon layui-icon-ok"></i>保存插件配置</button></div></form>`)
	return b.String()
}

func (a *App) pluginPageSMTP(s *reqState) string {
	msg := ""
	fail := func(err error) string {
		a.logError("save smtp setting failed", err)
		s.audit("plugin", "smtp.config", "fail", map[string]any{"reason": "save_failed"})
		s.cache["pluginWriteFailed"] = true
		a.writeInternalError(s.w, s.r)
		return ""
	}
	if s.r.Method == http.MethodPost {
		op := s.inputEnum("op", []string{"save", "test"}, "save", fromPost)
		if op == "save" {
			values := []struct{ key, value string }{
				{"plugin_smtp-mailer_host", s.inputText("host", "", 128, fromPost)},
				{"plugin_smtp-mailer_port", s.inputEnum("port", []string{"25", "465", "587"}, "465", fromPost)},
				{"plugin_smtp-mailer_encryption", s.inputEnum("encryption", []string{"none", "ssl", "tls"}, "ssl", fromPost)},
				{"plugin_smtp-mailer_username", s.inputEmail("username", "", fromPost)},
				{"plugin_smtp-mailer_from_name", s.inputText("from_name", "", 64, fromPost)},
				{"plugin_smtp-mailer_max_attempts", fmt.Sprint(clampInt(s.inputInt("max_attempts", 2, fromPost), 1, 5))},
			}
			for _, item := range values {
				if err := s.setOption(item.key, item.value); err != nil {
					return fail(err)
				}
			}
			if password := s.postPassword("password", 128); password != "" {
				if _, fromEnv := s.app.pluginEnvSecret("smtp-mailer", "password"); !fromEnv {
					if err := s.setOption("plugin_smtp-mailer_password", password); err != nil {
						return fail(err)
					}
				}
			}
			s.audit("plugin", "smtp.config", "success", map[string]any{"result": "success"})
			msg = `<div class="ui-flash ui-flash-success" role="status"><i class="layui-icon layui-icon-ok-circle"></i><span>` + stdhtml.EscapeString(pluginSmtpT(s, "saved")) + `</span><button type="button" class="ui-flash-close" aria-label="关闭">×</button></div>`
		} else if op == "test" {
			to := s.inputEmail("test_to", "", fromPost)
			client, err := s.smtpClient()
			var text string
			if to == "" {
				text = pluginSmtpT(s, "test_invalid_email")
			} else if err != nil {
				text = pluginSmtpT(s, "test_need_config")
			} else {
				subject := pluginSmtpT(s, "test_subject", s.opt("site_name", "个人博客"))
				if err := client.Send(s.ctx, to, subject, pluginSmtpT(s, "test_body")); err != nil {
					s.audit("plugin", "smtp.test", "fail", map[string]any{"result": "fail"})
					text = pluginSmtpT(s, "test_failed", truncateRunes(err.Error(), 200))
				} else {
					s.audit("plugin", "smtp.test", "success", map[string]any{"result": "success"})
					text = pluginSmtpT(s, "test_sent")
				}
			}
			msg = `<div class="ui-flash ui-flash-warn" role="status"><i class="layui-icon layui-icon-tips"></i><span>` + stdhtml.EscapeString(text) + `</span><button type="button" class="ui-flash-close" aria-label="关闭">×</button></div>`
		}
	}
	cfg := func(k, def string) string { return s.pluginOption("smtp-mailer", k, def) }
	port := cfg("port", "465")
	enc := cfg("encryption", "ssl")
	var b strings.Builder
	b.WriteString(msg)
	b.WriteString(`<form method="post" class="layui-form admin-form" data-confirm-password><input type="hidden" name="op" value="save">` + string(csrfField(s)))
	b.WriteString(`<div class="layui-form-item"><label class="layui-form-label">` + stdhtml.EscapeString(pluginSmtpT(s, "label_host")) + `</label><div class="layui-input-block"><input class="layui-input" type="text" name="host" value="` + stdhtml.EscapeString(cfg("host", "")) + `" placeholder="smtp.example.com" autocomplete="off"></div></div>`)
	b.WriteString(`<div class="layui-form-item"><label class="layui-form-label">` + stdhtml.EscapeString(pluginSmtpT(s, "label_port")) + `</label><div class="layui-input-block"><select name="port">`)
	for _, p := range []string{"25", "465", "587"} {
		sel := ""
		if port == p {
			sel = " selected"
		}
		b.WriteString(`<option value="` + p + `"` + sel + `>` + p + `</option>`)
	}
	b.WriteString(`</select></div></div><div class="layui-form-item"><label class="layui-form-label">` + stdhtml.EscapeString(pluginSmtpT(s, "label_encryption")) + `</label><div class="layui-input-block"><select name="encryption">`)
	for _, en := range []struct{ k, n string }{{"none", pluginSmtpT(s, "enc_none")}, {"ssl", "SSL"}, {"tls", "STARTTLS"}} {
		sel := ""
		if enc == en.k {
			sel = " selected"
		}
		b.WriteString(`<option value="` + en.k + `"` + sel + `>` + stdhtml.EscapeString(en.n) + `</option>`)
	}
	b.WriteString(`</select></div></div>`)
	b.WriteString(`<div class="layui-form-item"><label class="layui-form-label">` + stdhtml.EscapeString(pluginSmtpT(s, "label_account")) + `</label><div class="layui-input-block"><input class="layui-input" type="email" name="username" value="` + stdhtml.EscapeString(cfg("username", "")) + `" autocomplete="off"></div></div>`)
	passwordPlaceholder := pluginSmtpT(s, "keep_placeholder")
	if _, fromEnv := s.app.pluginEnvSecret("smtp-mailer", "password"); fromEnv {
		passwordPlaceholder = pluginSmtpT(s, "env_provided")
	}
	b.WriteString(`<div class="layui-form-item"><label class="layui-form-label">` + stdhtml.EscapeString(pluginSmtpT(s, "label_passcode")) + `</label><div class="layui-input-block"><input class="layui-input" type="password" name="password" maxlength="128" autocomplete="new-password" placeholder="` + stdhtml.EscapeString(passwordPlaceholder) + `"></div></div>`)
	b.WriteString(`<div class="layui-form-item"><label class="layui-form-label">` + stdhtml.EscapeString(pluginSmtpT(s, "label_from_name")) + `</label><div class="layui-input-block"><input class="layui-input" type="text" name="from_name" value="` + stdhtml.EscapeString(cfg("from_name", s.opt("site_name", "个人博客"))) + `" autocomplete="off"></div></div>`)
	attempts := clampInt(parseOptionInt(cfg("max_attempts", "2"), 2), 1, 5)
	b.WriteString(`<div class="layui-form-item"><label class="layui-form-label">` + stdhtml.EscapeString(pluginSmtpT(s, "label_max_attempts")) + `</label><div class="layui-input-block"><input class="layui-input" type="number" name="max_attempts" min="1" max="5" value="` + fmt.Sprint(attempts) + `"></div></div>`)
	b.WriteString(`<div class="form-actions"><button class="layui-btn" type="submit"><i class="layui-icon layui-icon-ok"></i>` + stdhtml.EscapeString(pluginSmtpT(s, "save")) + `</button></div></form>`)
	b.WriteString(`<div class="plugin-subsection"><form method="post" class="inline-form test-mail-form" data-confirm-password>` + string(csrfField(s)) + `<input type="hidden" name="op" value="test"><input class="layui-input" type="email" name="test_to" placeholder="` + stdhtml.EscapeString(pluginSmtpT(s, "test_placeholder")) + `" required><button class="layui-btn layui-btn-primary" type="submit"><i class="layui-icon layui-icon-release"></i>` + stdhtml.EscapeString(pluginSmtpT(s, "test_send")) + `</button></form></div>`)
	return b.String()
}

func stripAllSpaces(v string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, v)
}

func (a *App) pluginPageAliyun(s *reqState) string {
	msg := ""
	fail := func(err error) string {
		a.logError("save aliyun-sms setting failed", err)
		s.audit("plugin", "aliyun-sms.config", "fail", map[string]any{"reason": "save_failed"})
		s.cache["pluginWriteFailed"] = true
		a.writeInternalError(s.w, s.r)
		return ""
	}
	if s.r.Method == http.MethodPost {
		values := []struct{ key, value string }{
			{"plugin_aliyun-sms_access_key_id", s.inputText("access_key_id", "", 64, fromPost)},
			{"plugin_aliyun-sms_sign_name", s.inputText("sign_name", "", 32, fromPost)},
			{"plugin_aliyun-sms_template_code", s.inputText("template_code", "", 64, fromPost)},
			{"plugin_aliyun-sms_scheme_name", s.inputText("scheme_name", "", 20, fromPost)},
			{"plugin_aliyun-sms_valid_time", fmt.Sprint(clampInt(s.inputInt("valid_time", 10, fromPost), 1, 60))},
			{"plugin_aliyun-sms_interval", fmt.Sprint(clampInt(s.inputInt("interval", 60, fromPost), 0, 3600))},
			{"plugin_aliyun-sms_max_attempts", fmt.Sprint(clampInt(s.inputInt("max_attempts", 2, fromPost), 1, 5))},
		}
		for _, item := range values {
			if err := s.setOption(item.key, item.value); err != nil {
				return fail(err)
			}
		}
		if secret := stripAllSpaces(s.postPassword("access_key_secret", 128)); secret != "" {
			if _, fromEnv := s.app.pluginEnvSecret("aliyun-sms", "access_key_secret"); !fromEnv {
				if err := s.setOption("plugin_aliyun-sms_access_key_secret", secret); err != nil {
					return fail(err)
				}
			}
		}
		s.audit("plugin", "aliyun-sms.config", "success", map[string]any{"result": "success"})
		msg = `<div class="ui-flash ui-flash-success" role="status"><i class="layui-icon layui-icon-ok-circle"></i><span>配置已保存。</span><button type="button" class="ui-flash-close" aria-label="关闭">×</button></div>`
	}
	cfg := func(k, def string) string { return s.pluginOption("aliyun-sms", k, def) }
	esc := stdhtml.EscapeString
	akPlaceholder := "留空保持不变"
	if _, fromEnv := s.app.pluginEnvSecret("aliyun-sms", "access_key_secret"); fromEnv {
		akPlaceholder = "已由环境变量提供"
	}
	var b strings.Builder
	b.WriteString(msg)
	b.WriteString(`<form method="post" class="layui-form admin-form" data-confirm-password>` + string(csrfField(s)))
	field := func(label, name, typ, value, extra string) {
		placeholder := ""
		if name == "access_key_secret" {
			placeholder = ` placeholder="` + esc(akPlaceholder) + `"`
		}
		autoComplete := ` autocomplete="off"`
		if strings.Contains(extra, "autocomplete=") {
			autoComplete = ""
		}
		b.WriteString(`<div class="layui-form-item"><label class="layui-form-label">` + esc(label) + `</label><div class="layui-input-block"><input class="layui-input" type="` + typ + `" name="` + name + `" value="` + esc(value) + `" ` + extra + placeholder + autoComplete + `></div></div>`)
	}
	field("AccessKey ID", "access_key_id", "text", cfg("access_key_id", ""), "")
	field("AccessKey Secret", "access_key_secret", "password", "", `maxlength="128" autocomplete="new-password"`)
	field("短信签名", "sign_name", "text", cfg("sign_name", ""), "")
	field("模板编号", "template_code", "text", cfg("template_code", "100001"), "")
	field("方案名", "scheme_name", "text", cfg("scheme_name", ""), `maxlength="20"`)
	field("有效期（分钟）", "valid_time", "number", cfg("valid_time", "10"), `min="1" max="60"`)
	field("重发间隔（秒）", "interval", "number", cfg("interval", "60"), `min="0" max="3600"`)
	field("错误容忍次数", "max_attempts", "number", fmt.Sprint(clampInt(parseOptionInt(cfg("max_attempts", "2"), 2), 1, 5)), `min="1" max="5"`)
	b.WriteString(`<div class="form-actions"><button class="layui-btn" type="submit"><i class="layui-icon layui-icon-ok"></i>保存配置</button></div></form>`)
	return b.String()
}

func (a *App) pluginPageQQ(s *reqState) string {
	msg := ""
	fail := func(err error) string {
		a.logError("save qq-login setting failed", err)
		s.audit("plugin", "qq-login.save", "fail", map[string]any{"reason": "save_failed"})
		s.cache["pluginWriteFailed"] = true
		a.writeInternalError(s.w, s.r)
		return ""
	}
	if s.r.Method == http.MethodPost {
		appid := s.inputText("qq_appid", "", 64, fromPost)
		appkey := s.postPassword("qq_appkey", 128)
		rawDomain := s.inputText("qq_domain", "", 128, fromPost)
		domain, ok := normalizeQQDomain(rawDomain)
		if err := s.setOption("plugin_qq-login_appid", appid); err != nil {
			return fail(err)
		}
		if appkey != "" {
			if _, fromEnv := s.app.pluginEnvSecret("qq-login", "appkey"); !fromEnv {
				if err := s.setOption("plugin_qq-login_appkey", appkey); err != nil {
					return fail(err)
				}
			}
		}
		if ok {
			if err := s.setOption("plugin_qq-login_domain", domain); err != nil {
				return fail(err)
			}
		}
		s.audit("plugin", "qq-login.save", "success", map[string]any{"result": "success"})
		if !ok {
			msg = `<div class="ui-flash ui-flash-error" role="alert"><i class="layui-icon layui-icon-close-fill"></i><span>网站域名格式不合法，未保存该项。</span><button type="button" class="ui-flash-close" aria-label="关闭">×</button></div>`
		} else {
			msg = `<div class="ui-flash ui-flash-success" role="status"><i class="layui-icon layui-icon-ok-circle"></i><span>已保存。</span><button type="button" class="ui-flash-close" aria-label="关闭">×</button></div>`
		}
	}
	appid, _, domain := s.qqConfig()
	hasKey := s.pluginOption("qq-login", "appkey", "") != ""
	esc := stdhtml.EscapeString
	keyPlaceholder := "未配置"
	if _, fromEnv := s.app.pluginEnvSecret("qq-login", "appkey"); fromEnv {
		keyPlaceholder = "已由环境变量提供"
	} else if hasKey {
		keyPlaceholder = "已配置，如需更换请输入新值"
	}
	akStatus := "由系统自动生成"
	if _, fromEnv := s.app.pluginEnvSecret("qq-login", "secret"); fromEnv {
		akStatus = "已由环境变量提供"
	}
	callbackText := "（请先填写网站域名）"
	if domain != "" {
		_, _, d := s.qqConfig()
		callbackText = d + s.qqFrontURL("qqlogin-callback")
	}
	return msg + `<form method="post" class="layui-form admin-form" data-confirm-password>` + string(csrfField(s)) +
		`<div class="layui-form-item"><label class="layui-form-label">网站域名</label><div class="layui-input-block"><input class="layui-input" type="text" name="qq_domain" maxlength="128" value="` + esc(domain) + `" placeholder="https://blog.example.com" autocomplete="off"></div></div>` +
		`<div class="layui-form-item"><label class="layui-form-label">APP ID</label><div class="layui-input-block"><input class="layui-input" type="text" name="qq_appid" maxlength="64" value="` + esc(appid) + `" autocomplete="off"></div></div>` +
		`<div class="layui-form-item"><label class="layui-form-label">APP Key</label><div class="layui-input-block"><input class="layui-input" type="password" name="qq_appkey" maxlength="128" autocomplete="new-password" placeholder="` + esc(keyPlaceholder) + `"></div></div>` +
		`<div class="layui-form-item"><label class="layui-form-label">状态签名密钥</label><div class="layui-input-block"><input class="layui-input" type="text" value="` + esc(akStatus) + `" readonly></div></div>` +
		`<div class="layui-form-item"><label class="layui-form-label">回调地址</label><div class="layui-input-block"><input class="layui-input" type="text" value="` + esc(callbackText) + `" readonly></div></div>` +
		`<div class="form-actions"><button class="layui-btn" type="submit"><i class="layui-icon layui-icon-ok"></i>保存</button></div></form>`
}
