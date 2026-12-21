package app

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"myblog/internal/schema"
)

// adminSettingOpts 只向设置页模板暴露安全站点/安全约定键，绝不透传完整 opts（含已解密插件密钥）。
func adminSettingOpts(s *reqState) map[string]string {
	safeKeys := []string{
		"site_name", "site_motto", "site_description", "site_keywords", "posts_per_page",
		"timezone", "admin_locale", "post_audit", "comment_audit", "comments_closed",
		"rewrite_enabled", "register_disabled", "login_max_fail", "login_lock_minutes",
		"session_timeout_minutes", "log_retention_days", "pwd_expire_days", "pwd_history_count",
		"pwd_expire_enabled", "ip_header_enabled", "ip_header_name", "debug", "require_signed_packages",
	}
	out := make(map[string]string, len(safeKeys))
	for _, key := range safeKeys {
		if v, ok := s.opts[key]; ok {
			out[key] = v
		}
	}
	return out
}

func (a *App) adminSettingSite(s *reqState) {
	if !s.requireCap("manage_options") {
		return
	}
	a.renderAdmin(s, s.adminT("admin.menu.setting_site"), "setting_site", map[string]any{"langList": a.availableAdminLocales(), "opts": adminSettingOpts(s)})
}

func (a *App) availableAdminLocales() map[string]string {
	packs, names := loadLangPacks(filepathJoin(a.cfg.ThemeDir, "admin-default"))
	out := map[string]string{}
	for code := range packs {
		out[code] = names[code]
	}
	return out
}

func filepathJoin(parts ...string) string {
	out := ""
	for i, p := range parts {
		if i == 0 {
			out = p
		} else {
			out = strings.TrimRight(out, `/\`) + "/" + strings.TrimLeft(p, `/\`)
		}
	}
	return out
}

func (a *App) adminSettingSiteSave(s *reqState) {
	if !s.requireCap("manage_options") {
		return
	}
	changed := []string{}
	mark := func(key, value string) error {
		if s.opt(key, "") != value {
			changed = append(changed, key)
		}
		return s.setOption(key, value)
	}
	items := []struct {
		key, def string
		max      int
	}{
		{"site_name", "个人博客", 64}, {"site_motto", "", 128}, {"site_description", "", 255}, {"site_keywords", "", 255},
	}
	for _, item := range items {
		val := s.inputText(item.key, item.def, item.max, fromPost)
		if err := mark(item.key, val); err != nil {
			a.logError("save site setting failed", err)
			s.audit("setting", "setting.site", "fail", map[string]any{"reason": "save_failed", "key": item.key})
			a.writeInternalError(s.w, s.r)
			return
		}
	}
	failSave := func(key string, err error) {
		a.logError("save site setting failed key="+key, err)
		s.audit("setting", "setting.site", "fail", map[string]any{"reason": "save_failed", "key": key})
		a.writeInternalError(s.w, s.r)
	}
	perPage := clampInt(s.inputInt("posts_per_page", 10, fromPost), 1, 50)
	if err := mark("posts_per_page", strconv.Itoa(perPage)); err != nil {
		failSave("posts_per_page", err)
		return
	}
	for _, key := range []string{"post_audit", "comment_audit", "comments_closed", "rewrite_enabled", "register_disabled"} {
		val := "0"
		if s.inputInt(key, 0, fromPost) == 1 {
			val = "1"
		}
		if err := mark(key, val); err != nil {
			failSave(key, err)
			return
		}
	}
	locales := a.availableAdminLocales()
	locale := s.inputEnum("admin_locale", mapKeys(locales), "zh_CN", fromPost)
	if err := mark("admin_locale", locale); err != nil {
		failSave("admin_locale", err)
		return
	}
	tz := s.inputText("timezone", "Asia/Shanghai", 64, fromPost)
	location, err := time.LoadLocation(tz)
	if err != nil {
		tz = "Asia/Shanghai"
		location, _ = time.LoadLocation(tz)
	}
	if err := mark("timezone", tz); err != nil {
		failSave("timezone", err)
		return
	}
	if location != nil {
		a.loc = location
		time.Local = location
	}
	s.audit("setting", "setting.site", "success", map[string]any{"changed": changed})
	s.flashSet("success", s.adminT("admin.setting.site_saved"))
	s.redirect(a.adminURL("setting/site"))
}

func mapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (a *App) adminSettingSecurity(s *reqState) {
	if !s.requireCap("manage_security") {
		return
	}
	approvals := map[string]any{}
	plugins := map[string]any{}
	for _, slug := range s.extActiveSlugs("plugin") {
		plugins[slug] = s.imgApprovalInfo("plugin", slug)
	}
	approvals["plugin"] = plugins
	themeName := s.resolveTheme("front")
	approvals["theme"] = map[string]any{themeName: s.imgApprovalInfo("theme", themeName)}
	a.renderAdmin(s, s.adminT("admin.menu.setting_security"), "setting_security", map[string]any{
		"mediaApproval": approvals, "opts": adminSettingOpts(s),
		"configuredHosts":     s.configuredImgHosts(),
		"configuredHostsText": strings.Join(s.configuredImgHosts(), ","),
		"trustedProxyCIDRs":   s.opt("trusted_proxy_cidrs", defaultTrustedProxyCIDRs),
		"trustedKeys":         a.trustedKeyIDs(),
	})
}

func (a *App) adminSettingSecuritySave(s *reqState) {
	if !s.requireCap("manage_security") {
		return
	}
	if !s.confirmCurrentPassword(s.postPassword("current_password", 128)) {
		s.audit("security", "setting.security", "fail", map[string]any{"reason": "password_confirmation_failed"})
		s.flashSet("error", s.adminT("admin.user.operator_pwd_required"))
		s.redirect(a.adminURL("setting/security"))
		return
	}
	changed := []string{}
	mediaChanges := make([]map[string]any, 0)
	active := map[string]map[string]imgApprovalInfo{"plugin": {}, "theme": {}}
	for _, slug := range s.extActiveSlugs("plugin") {
		active["plugin"][slug] = s.imgApprovalInfo("plugin", slug)
	}
	themeName := s.resolveTheme("front")
	active["theme"][themeName] = s.imgApprovalInfo("theme", themeName)
	// 先检查全部令牌，避免部分写入后才发现另一个声明已被更换。
	for _, kind := range []string{"plugin", "theme"} {
		for id, info := range active[kind] {
			suffix := kind + "_" + id
			token := s.inputText("img_token_"+suffix, "", 64, fromPost)
			if token == "" {
				continue
			}
			text, _ := s.postRaw("img_hosts_"+suffix, 12001)
			if !info.Valid {
				continue
			}
			hosts, valid := s.validateImgApproval(kind, id, token, text)
			if !valid {
				s.audit("security", "setting.security", "fail", map[string]any{"reason": "media_confirmation_invalid", "extension": suffix})
				s.flashSet("error", s.adminT("admin.media.invalid_or_changed"))
				s.redirect(a.adminURL("setting/security"))
				return
			}
			mediaChanges = append(mediaChanges, map[string]any{"kind": kind, "id": id, "token": token, "text": text, "hosts": hosts, "old": info.Selected})
		}
	}
	// 可信代理列表在任何写入之前校验，非法输入拒绝保存且不产生部分更新。
	trustedRaw, trustedPresent := s.rawInput("trusted_proxy_cidrs", fromPost)
	if !trustedPresent {
		trustedRaw = ""
	}
	trustedValid := len(trustedRaw) <= 4000 && strings.IndexByte(trustedRaw, 0) < 0
	var trustedList []string
	if trustedValid {
		trustedList, trustedValid = parseTrustedProxyCIDRs(trustedRaw)
	}
	if !trustedValid {
		s.audit("security", "setting.security", "fail", map[string]any{"reason": "trusted_proxy_cidrs_invalid"})
		s.flashSet("error", adminMsg(s, "admin.security.trusted_proxies_invalid", "可信代理 IP/CIDR 列表包含非法条目，未保存任何更改"))
		s.redirect(a.adminURL("setting/security"))
		return
	}
	trustedValue := strings.Join(trustedList, ",")
	if s.inputInt("pwd_history_count", 0, fromPost) > 0 {
		if err := schema.EnsurePasswordHistory(s.ctx, a.db); err != nil {
			s.audit("security", "setting.security", "fail", map[string]any{"reason": "password_history_schema_failed"})
			a.logError("password history table ensure failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
	}
	saved := []string{}
	for _, change := range mediaChanges {
		kind := stringValue(change["kind"])
		id := stringValue(change["id"])
		suffix := kind + "_" + id
		if !s.saveImgApproval(kind, id, stringValue(change["token"]), stringValue(change["text"])) {
			s.audit("security", "setting.security", "fail", map[string]any{"reason": "media_confirmation_invalid", "extension": suffix, "applied": saved})
			if len(saved) == 0 {
				s.flashSet("error", s.adminT("admin.media.invalid_or_changed"))
			} else {
				s.flashSet("error", s.adminT("admin.media.partial_saved"))
			}
			s.redirect(a.adminURL("setting/security"))
			return
		}
		hosts := change["hosts"].([]string)
		old := change["old"].([]string)
		if !equalStringSlices(hosts, old) {
			changed = append(changed, "img_hosts_"+suffix)
			saved = append(saved, suffix)
			s.audit("security", "setting.media_hosts", "success", map[string]any{"extension": suffix, "before": old, "after": hosts})
		}
	}
	intRules := []struct {
		key         string
		def, lo, hi int
	}{
		{"login_max_fail", 5, 1, 20}, {"login_lock_minutes", 10, 1, 1440}, {"session_timeout_minutes", 30, 1, 1440},
		{"pwd_expire_days", 90, 30, 365}, {"pwd_history_count", 0, 0, 24}, {"log_retention_days", 180, 180, 3650},
	}
	for _, rule := range intRules {
		val := clampInt(s.inputInt(rule.key, rule.def, fromPost), rule.lo, rule.hi)
		if old := s.optInt(rule.key, rule.def); old != val {
			changed = append(changed, rule.key)
		}
		if err := s.setOption(rule.key, strconv.Itoa(val)); err != nil {
			a.logError("save security option failed", err)
			s.audit("security", "setting.security", "fail", map[string]any{"reason": "save_failed", "key": rule.key})
			a.writeInternalError(s.w, s.r)
			return
		}
	}
	for _, key := range []string{"pwd_expire_enabled", "ip_header_enabled", "debug", "require_signed_packages"} {
		val := "0"
		if s.inputInt(key, 0, fromPost) == 1 {
			val = "1"
		}
		if s.opt(key, "0") != val {
			changed = append(changed, key)
		}
		if err := s.setOption(key, val); err != nil {
			a.logError("save security option failed", err)
			s.audit("security", "setting.security", "fail", map[string]any{"reason": "save_failed", "key": key})
			a.writeInternalError(s.w, s.r)
			return
		}
	}
	headerRaw := s.inputText("ip_header_name", "X-Forwarded-For", 255, fromPost)
	validHeader := regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	parts := []string{}
	for _, part := range strings.Split(headerRaw, ",") {
		part = strings.TrimSpace(part)
		if part != "" && validHeader.MatchString(part) && !containsString(parts, part) {
			parts = append(parts, part)
		}
	}
	headerName := strings.Join(parts, ",")
	if headerName == "" {
		headerName = "X-Forwarded-For"
	}
	if s.opt("ip_header_name", "X-Forwarded-For") != headerName {
		changed = append(changed, "ip_header_name")
	}
	if err := s.setOption("ip_header_name", headerName); err != nil {
		a.logError("save security option failed", err)
		s.audit("security", "setting.security", "fail", map[string]any{"reason": "save_failed", "key": "ip_header_name"})
		a.writeInternalError(s.w, s.r)
		return
	}
	if s.opt("trusted_proxy_cidrs", defaultTrustedProxyCIDRs) != trustedValue {
		changed = append(changed, "trusted_proxy_cidrs")
	}
	if err := s.setOption("trusted_proxy_cidrs", trustedValue); err != nil {
		a.logError("save security option failed", err)
		s.audit("security", "setting.security", "fail", map[string]any{"reason": "save_failed", "key": "trusted_proxy_cidrs"})
		a.writeInternalError(s.w, s.r)
		return
	}
	hostLines := s.inputText("img_ext_hosts_text", "", 4000, fromPost)
	rawParts := regexp.MustCompile(`[\r\n,;]+`).Split(hostLines, -1)
	hosts := sanitizeHostList(rawParts)
	hostJSONValue := hostJSON(hosts)
	oldHosts := s.opt("img_ext_hosts", "[]")
	if oldHosts != hostJSONValue {
		changed = append(changed, "img_ext_hosts")
	}
	if err := s.setOption("img_ext_hosts", hostJSONValue); err != nil {
		a.logError("save security option failed", err)
		s.audit("security", "setting.security", "fail", map[string]any{"reason": "save_failed", "key": "img_ext_hosts"})
		a.writeInternalError(s.w, s.r)
		return
	}
	s.audit("security", "setting.security", "success", map[string]any{"changed": changed})
	s.flashSet("success", s.adminT("admin.setting.security_saved"))
	s.redirect(a.adminURL("setting/security"))
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ---------- navigation ----------

type navFlatRow struct {
	Index  int
	Title  string
	URL    string
	Parent int
}

func flattenNavItems(items []map[string]any) []navFlatRow {
	out := []navFlatRow{}
	for _, row := range items {
		parentIdx := len(out)
		title, _ := row["title"].(string)
		u, _ := row["url"].(string)
		out = append(out, navFlatRow{Index: parentIdx, Title: title, URL: u, Parent: -1})
		children, _ := row["children"].([]map[string]any)
		for _, child := range children {
			ct, _ := child["title"].(string)
			cu, _ := child["url"].(string)
			out = append(out, navFlatRow{Index: len(out), Title: ct, URL: cu, Parent: parentIdx})
		}
	}
	return out
}

func sanitizeNavItem(title, rawURL string, allowEmpty bool) (string, string, bool) {
	title = strings.TrimSpace(title)
	u := strings.TrimSpace(rawURL)
	if title == "" {
		return "", "", false
	}
	if u == "" {
		return title, "", allowEmpty
	}
	isRelative := strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "//")
	isAbsolute := regexp.MustCompile(`(?i)^https?://`).MatchString(u)
	isPlain := !strings.Contains(u, ":") && !strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "\\")
	if !isRelative && !isAbsolute && !isPlain {
		return "", "", false
	}
	return title, u, true
}

func (a *App) adminSettingNav(s *reqState) {
	if !s.requireCap("manage_options") {
		return
	}
	flat := flattenNavItems(s.navItems())
	a.renderAdmin(s, s.adminT("admin.menu.setting_nav"), "setting_nav", map[string]any{"rows": flat, "total": len(flat)})
}

const navOrderMaxBytes = 4096

// navRowOrder 规范化拖拽排序提交的行号顺序：忽略非法、越界与重复行号，
// 缺失行号按升序追加，并跳过 deleted 判定为已删除的行。
func navRowOrder(raw string, total int, deleted func(int) bool) []int {
	order := make([]int, 0, total)
	if total <= 0 {
		return order
	}
	handled := make([]bool, total)
	consider := func(idx int) {
		if handled[idx] {
			return
		}
		handled[idx] = true
		if deleted != nil && deleted(idx) {
			return
		}
		order = append(order, idx)
	}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		idx, err := strconv.Atoi(part)
		if err != nil || idx < 0 || idx >= total {
			continue
		}
		consider(idx)
	}
	for i := 0; i < total; i++ {
		consider(i)
	}
	return order
}

func (a *App) adminSettingNavSave(s *reqState) {
	if !s.requireCap("manage_options") {
		return
	}
	total := s.inputInt("row_total", -1, fromPost)
	if total < 0 {
		total = len(flattenNavItems(s.navItems()))
	}
	if total > 500 {
		total = 500
	}
	rawOrder, _ := s.postRaw("nav_order", navOrderMaxBytes)
	order := navRowOrder(rawOrder, total, func(i int) bool {
		return s.inputInt(fmt.Sprintf("del_%d", i), 0, fromPost) == 1
	})
	type navRow struct {
		Title, URL string
		Parent     int
	}
	rows := []navRow{}
	oldIndexToNew := map[int]int{}
	for _, i := range order {
		title, u, ok := sanitizeNavItem(s.inputText(fmt.Sprintf("title_%d", i), "", 32, fromPost), s.inputText(fmt.Sprintf("url_%d", i), "", 255, fromPost), true)
		if !ok {
			continue
		}
		if s.inputInt(fmt.Sprintf("fresh_%d", i), 0, fromPost) == 1 && u == "" {
			s.audit("setting", "setting.nav", "fail", map[string]any{"reason": "fresh_empty_url"})
			s.flashSet("error", s.adminT("admin.setting.nav_fresh_empty_url"))
			s.redirect(a.adminURL("setting/nav"))
			return
		}
		parentOld := s.inputInt(fmt.Sprintf("parent_%d", i), -1, fromPost)
		parentNew := -1
		if mapped, exists := oldIndexToNew[parentOld]; exists && parentOld >= 0 && parentOld < i {
			parentNew = mapped
		}
		oldIndexToNew[i] = len(rows)
		rows = append(rows, navRow{Title: title, URL: u, Parent: parentNew})
	}
	if len(rows) > 30 {
		rows = rows[:30]
	}
	if title, u, ok := sanitizeNavItem(s.inputText("new_title", "", 32, fromPost), s.inputText("new_url", "", 255, fromPost), false); ok && len(rows) < 30 {
		rows = append(rows, navRow{Title: title, URL: u, Parent: -1})
	}
	type rebuildRow struct {
		Title, URL string
		Parent     int
	}
	converted := make([]rebuildRow, len(rows))
	for i, row := range rows {
		// 保存时 parent 已映射为重建后的行索引；
		// 因删除行会改变行号，这里按新下标保留父引用并校验父必须在更早位置。
		parent := row.Parent
		converted[i] = rebuildRow{Title: row.Title, URL: row.URL, Parent: parent}
	}
	// 独立实现新索引的父子重建，父必须指向更早的顶层行。
	items := []map[string]any{}
	topMap := map[int]int{}
	childLists := map[int][]map[string]any{}
	for idx, row := range converted {
		if row.Parent >= 0 && row.Parent < idx {
			if _, ok := topMap[row.Parent]; ok {
				if row.URL != "" {
					childLists[row.Parent] = append(childLists[row.Parent], map[string]any{"title": row.Title, "url": row.URL})
				}
				continue
			}
		}
		topMap[idx] = len(items)
		items = append(items, map[string]any{"title": row.Title, "url": row.URL, "children": []map[string]any{}})
	}
	for parent, children := range childLists {
		if idx, ok := topMap[parent]; ok {
			items[idx]["children"] = children
		}
	}
	finalItems := []map[string]any{}
	for _, item := range items {
		children := item["children"].([]map[string]any)
		if item["url"] == "" && len(children) == 0 {
			continue
		}
		finalItems = append(finalItems, item)
	}
	encoded, _ := json.Marshal(finalItems)
	if err := s.setOption("nav_items", string(encoded)); err != nil {
		a.logError("save navigation failed", err)
		s.audit("setting", "setting.nav", "fail", map[string]any{"reason": "save_failed"})
		a.writeInternalError(s.w, s.r)
		return
	}
	delete(s.cache, "navItems")
	s.audit("setting", "setting.nav", "success", map[string]any{"count": len(finalItems)})
	s.flashSet("success", s.adminT("admin.setting.nav_saved"))
	s.redirect(a.adminURL("setting/nav"))
}
