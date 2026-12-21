package app

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	adminModulePattern = regexp.MustCompile(`^[a-z]+(?:/[a-z_]+)?$`)
	adminViewPattern   = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
)

// adminPageCSP 为后台渲染页统一下发严格 CSP：脚本只允许同源外部文件，禁止内联脚本；
// 样式保留 unsafe-inline 以兼容 Layui/Vditor 运行时注入的内联样式。
const adminPageCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'; object-src 'none'"

var adminModules = map[string]map[string]bool{
	"dashboard": {"index": true},
	"post":      {"list": true, "edit": true, "save": true, "top": true, "delete": true, "restore": true, "destroy": true, "audit": true},
	"comment":   {"list": true, "audit": true, "delete": true, "restore": true},
	"category":  {"list": true, "save": true, "delete": true},
	"user":      {"list": true, "edit": true, "save": true, "unlock": true, "ban": true, "unban": true, "deregister": true, "restore": true},
	"setting":   {"site": true, "site_save": true, "security": true, "security_save": true, "nav": true, "nav_save": true},
	"theme":     {"list": true, "activate": true, "delete": true, "setting": true, "setting_save": true, "upload": true},
	"plugin":    {"list": true, "upload": true, "activate": true, "deactivate": true, "uninstall": true, "cleanup_orphan": true, "page": true},
	"log":       {"list": true, "export": true},
	"profile":   {"index": true, "save": true, "password": true, "password_save": true},
	"upload":    {"image": true, "avatar": true},
	"auth":      {"logout": true},
}

var adminPageActions = map[string]bool{
	"dashboard/index": true, "post/list": true, "post/edit": true, "comment/list": true,
	"category/list": true, "user/list": true, "user/edit": true, "setting/site": true,
	"setting/security": true, "setting/nav": true, "theme/list": true, "theme/setting": true,
	"plugin/list": true, "plugin/page": true, "log/list": true, "profile/index": true,
	"profile/password": true,
}

func (a *App) handleAdmin(s *reqState) {
	m := s.adminAction
	if !adminModulePattern.MatchString(m) {
		a.adminForbidden(s, "invalid admin path")
		return
	}
	parts := strings.SplitN(m, "/", 2)
	module := parts[0]
	action := "index"
	if len(parts) == 2 {
		action = parts[1]
	}
	if module == "auth" && action == "logout" {
		if s.r.Method == http.MethodPost {
			s.logout()
		}
		s.redirect(a.urlFor(s, "login", nil))
		return
	}
	if s.currentUser() == nil {
		s.redirect(a.urlFor(s, "login", nil))
		return
	}
	isPasswordFlow := module == "profile" && (action == "password" || action == "password_save")
	if s.sess.PwdExpired && !isPasswordFlow {
		s.audit("auth", "password.expired", "fail", map[string]any{"module": module, "action": action})
		s.flashSet("error", s.adminT("admin.auth.pwd_expired"))
		s.redirect(a.adminURL("profile/password"))
		return
	}
	actions, ok := adminModules[module]
	if !ok || !actions[action] {
		a.adminForbidden(s, "unknown module or action")
		return
	}
	if !adminPageActions[module+"/"+action] && s.r.Method != http.MethodPost {
		s.w.Header().Set("Allow", "POST")
		s.audit("security", "admin.method_denied", "fail", map[string]any{"module": module, "action": action})
		http.Error(s.w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	// 所有 POST 的 CSRF 已由 beginRequest 统一校验，各动作仍逐项检查能力点。
	switch module + "/" + action {
	case "dashboard/index":
		a.adminDashboard(s)
	case "post/list":
		a.adminPostList(s)
	case "post/edit":
		a.adminPostEdit(s)
	case "post/save":
		a.adminPostSave(s)
	case "post/top":
		a.adminPostTop(s)
	case "post/delete":
		a.adminPostDelete(s)
	case "post/restore":
		a.adminPostRestore(s)
	case "post/destroy":
		a.adminPostDestroy(s)
	case "post/audit":
		a.adminPostAudit(s)
	case "comment/list":
		a.adminCommentList(s)
	case "comment/audit":
		a.adminCommentAudit(s)
	case "comment/delete":
		a.adminCommentDelete(s)
	case "comment/restore":
		a.adminCommentRestore(s)
	case "category/list":
		a.adminCategoryList(s)
	case "category/save":
		a.adminCategorySave(s)
	case "category/delete":
		a.adminCategoryDelete(s)
	case "user/list":
		a.adminUserList(s)
	case "user/edit":
		a.adminUserEdit(s)
	case "user/save":
		a.adminUserSave(s)
	case "user/unlock":
		a.adminUserUnlock(s)
	case "user/ban":
		a.adminUserBan(s)
	case "user/unban":
		a.adminUserUnban(s)
	case "user/deregister":
		a.adminUserDeregister(s)
	case "user/restore":
		a.adminUserRestore(s)
	case "setting/site":
		a.adminSettingSite(s)
	case "setting/site_save":
		a.adminSettingSiteSave(s)
	case "setting/security":
		a.adminSettingSecurity(s)
	case "setting/security_save":
		a.adminSettingSecuritySave(s)
	case "setting/nav":
		a.adminSettingNav(s)
	case "setting/nav_save":
		a.adminSettingNavSave(s)
	case "theme/list":
		a.adminThemeList(s)
	case "theme/activate":
		a.adminThemeActivate(s)
	case "theme/delete":
		a.adminThemeDelete(s)
	case "theme/setting":
		a.adminThemeSetting(s)
	case "theme/setting_save":
		a.adminThemeSettingSave(s)
	case "theme/upload":
		a.adminThemeUpload(s)
	case "plugin/list":
		a.adminPluginList(s)
	case "plugin/upload":
		a.adminPluginUpload(s)
	case "plugin/activate":
		a.adminPluginActivate(s)
	case "plugin/deactivate":
		a.adminPluginDeactivate(s)
	case "plugin/uninstall":
		a.adminPluginUninstall(s)
	case "plugin/cleanup_orphan":
		a.adminPluginCleanupOrphan(s)
	case "plugin/page":
		a.adminPluginPage(s)
	case "log/list":
		a.adminLogList(s)
	case "log/export":
		a.adminLogExport(s)
	case "profile/index":
		a.adminProfile(s)
	case "profile/save":
		a.adminProfileSave(s)
	case "profile/password":
		a.adminProfilePassword(s)
	case "profile/password_save":
		a.adminProfilePasswordSave(s)
	case "upload/image":
		a.adminUploadImage(s)
	case "upload/avatar":
		a.adminUploadAvatar(s)
	default:
		a.adminForbidden(s, "unknown action")
	}
}

func (a *App) adminForbidden(s *reqState, reason string) {
	s.audit("security", "admin.forbidden", "fail", map[string]any{"uri": truncateText(s.r.URL.RequestURI(), 200), "reason": reason})
	s.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	s.w.WriteHeader(http.StatusForbidden)
	_, _ = s.w.Write([]byte("403 Forbidden: invalid request"))
}

func (a *App) adminMenu(s *reqState) []map[string]any {
	current := s.adminAction
	if current == "" {
		current = "dashboard"
	}
	items := []struct{ m, key, cap, icon, group string }{
		{"dashboard", "admin.menu.dashboard", "read", "layui-icon-console", "工作台"},
		{"post/list", "admin.menu.post", "edit_posts", "layui-icon-file", "内容"},
		{"comment/list", "admin.menu.comment", "manage_comments", "layui-icon-dialogue", "内容"},
		{"category/list", "admin.menu.category", "manage_categories", "layui-icon-tabs", "内容"},
		{"user/list", "admin.menu.user", "manage_users", "layui-icon-user", "系统"},
		{"theme/list", "admin.menu.theme", "manage_themes", "layui-icon-template-1", "系统"},
		{"plugin/list", "admin.menu.plugin", "manage_plugins", "layui-icon-app", "系统"},
		{"log/list", "admin.menu.log", "view_logs", "layui-icon-log", "系统"},
		{"setting/site", "admin.menu.setting_site", "manage_options", "layui-icon-website", "设置"},
		{"setting/nav", "admin.menu.setting_nav", "manage_options", "layui-icon-list", "设置"},
		{"setting/security", "admin.menu.setting_security", "manage_security", "layui-icon-password", "设置"},
		{"profile", "admin.menu.profile", "edit_profile", "layui-icon-username", "账户"},
	}
	out := []map[string]any{}
	for _, item := range items {
		if !s.checkCap(item.cap) {
			continue
		}
		active := current == item.m || strings.HasPrefix(current, item.m+"/")
		out = append(out, map[string]any{"m": item.m, "name": s.adminT(item.key), "active": active, "icon": item.icon, "group": item.group})
	}
	return out
}

func (a *App) executeAdminTheme(s *reqState, themeName, view string, data map[string]any) ([]byte, error) {
	if !themeDirPattern.MatchString(themeName) {
		return nil, errors.New("invalid admin theme")
	}
	if !adminViewPattern.MatchString(view) {
		return nil, errors.New("invalid admin view")
	}
	dir := filepath.Join(a.cfg.ThemeDir, themeName)
	pack, err := s.loadThemePack(themeName)
	if err != nil {
		return nil, err
	}
	if pack.Meta.Type != "admin" && themeName != "admin-default" {
		return nil, errors.New("theme type mismatch")
	}
	// 默认后台主题也必须通过同一完整性校验，防止内核模板函数被静默绕过。
	if err := a.validateAdminTheme(dir); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open admin theme: %w", err)
	}
	defer func() { _ = root.Close() }()
	// 后台主题与前台 activeTheme 分开保存；密码弹窗等内核组件不能因查询前台文案而覆盖脚本主题。
	s.adminTheme = themeName
	ctx := a.adminBaseContext(s, data)
	tpl := template.New("root").Funcs(s.templateFuncs(pack))
	entries := []string{"templates/layout.html"}
	compDir := filepath.Join(dir, "templates", "components")
	if list, err := os.ReadDir(compDir); err == nil {
		for _, e := range list {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".html") {
				entries = append(entries, "templates/components/"+e.Name())
			}
		}
	}
	entries = append(entries, "templates/pages/"+view+".html")
	for _, rel := range entries {
		// os.Root 将读取约束在主题目录内，拒绝任何越界路径与外部符号链接。
		raw, err := root.ReadFile(filepath.FromSlash(rel))
		if err != nil {
			return nil, fmt.Errorf("admin theme missing %s", rel)
		}
		if _, err := tpl.New(filepath.Base(rel)).Parse(string(raw)); err != nil {
			return nil, fmt.Errorf("parse admin %s: %w", rel, err)
		}
	}
	if tpl.Lookup("layout") == nil || tpl.Lookup("content") == nil {
		return nil, errors.New("admin theme layout/content incomplete")
	}
	var buf bytes.Buffer
	if err := tpl.ExecuteTemplate(&buf, "layout", ctx); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (a *App) adminBaseContext(s *reqState, data map[string]any) map[string]any {
	u := s.currentUser()
	currentM := s.adminAction
	if currentM == "" {
		currentM = "dashboard"
	}
	siteName := s.opt("site_name", "个人博客")
	menuItems := a.adminMenu(s)
	menuGroups := []map[string]any{}
	groupIndex := map[string]int{}
	for _, item := range menuItems {
		group := stringValue(item["group"])
		// 个人资料/改密/退出固定在右上角账户菜单，避免侧栏 Footer 循环堆叠。
		if group == "账户" {
			continue
		}
		idx, ok := groupIndex[group]
		if !ok {
			idx = len(menuGroups)
			groupIndex[group] = idx
			menuGroups = append(menuGroups, map[string]any{"name": group, "items": []map[string]any{}})
		}
		menuGroups[idx]["items"] = append(menuGroups[idx]["items"].([]map[string]any), item)
	}
	ctx := map[string]any{
		"site":        map[string]any{"name": siteName},
		"currentUser": u, "loggedIn": u != nil, "isAdmin": u != nil && u.Role == "admin",
		"csrfToken": s.csrfToken(), "flash": s.flashPull(), "menuItems": menuItems, "menuGroups": menuGroups,
		"currentM": currentM, "locale": s.adminT("admin.common.locale_code"),
		"title": "", "pageTitle": "",
	}
	for k, v := range data {
		ctx[k] = v
	}
	title := stringValue(data["pageTitle"])
	ctx["title"] = title
	ctx["pageTitle"] = title + " · " + siteName
	return ctx
}

func (a *App) renderAdmin(s *reqState, title, view string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["pageTitle"] = title
	themeName := s.resolveTheme("admin")
	htmlOut, err := a.executeAdminTheme(s, themeName, view, data)
	if err != nil {
		a.logError("admin theme render failed", err)
		s.audit("template", "template.render.failed", "fail", map[string]any{"theme": themeName, "view": view, "reason": "render_failed"})
		fallback, ferr := a.executeAdminTheme(s, "admin-default", view, data)
		if ferr != nil {
			a.logError("admin default theme render failed", ferr)
			a.writeInternalError(s.w, s.r)
			return
		}
		htmlOut = fallback
	}
	s.w.Header().Set("Content-Security-Policy", adminPageCSP)
	s.w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = s.w.Write(htmlOut) // #nosec G705 -- htmlOut 由 html/template 自动转义生成，并配合 adminPageCSP 输出
}
