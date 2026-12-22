package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	stdhtml "html"
	"html/template"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	themeDirPattern = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
	langCodePattern = regexp.MustCompile(`^[a-z]{2}_[A-Z]{2}$`)
	langFilePattern = regexp.MustCompile(`^[a-z]{2}_[A-Z]{2}\.json$`)

	adminScriptTagPattern   = regexp.MustCompile(`(?is)<script\b([^>]*)>`)
	adminHTMLTagPattern     = regexp.MustCompile(`(?is)<[a-z][a-z0-9-]*\b[^>]*>`)
	adminScriptSrcAttr      = regexp.MustCompile(`(?i)(?:^|\s)src\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	adminScriptTypeAttr     = regexp.MustCompile(`(?i)(?:^|\s)type\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	adminInlineEventPattern = regexp.MustCompile(`(?i)\son[a-z][a-z0-9_-]*\s*=`)
)

type themeMeta struct {
	Slug         string         `json:"slug"`
	Name         string         `json:"name"`
	Author       string         `json:"author"`
	Description  string         `json:"description"`
	Version      string         `json:"version"`
	Type         string         `json:"type"`
	Contract     string         `json:"contract"`
	Renderer     string         `json:"renderer"`
	ClientMode   bool           `json:"client_render"`
	Capabilities map[string]any `json:"capabilities"`
}

type themePack struct {
	Dir       string
	Slug      string
	Meta      themeMeta
	Langs     map[string]map[string]string
	LangNames map[string]string
}

func readThemeMeta(dir, slug string) (themeMeta, error) {
	var meta themeMeta
	root, err := os.OpenRoot(dir)
	if err != nil {
		return meta, err
	}
	defer root.Close()
	raw, err := root.ReadFile("theme.json")
	if err != nil {
		return meta, err
	}
	if len(raw) > 32768 {
		return meta, errors.New("theme metadata too large")
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return meta, err
	}
	if meta.Slug == "" {
		meta.Slug = slug
	}
	return meta, nil
}

func loadLangPacks(themeDir string) (map[string]map[string]string, map[string]string) {
	packs := map[string]map[string]string{}
	names := map[string]string{}
	entries, err := os.ReadDir(filepath.Join(themeDir, "langs"))
	if err != nil {
		return packs, names
	}
	root, err := os.OpenRoot(themeDir)
	if err != nil {
		return packs, names
	}
	defer root.Close()
	for _, entry := range entries {
		if entry.IsDir() || !langFilePattern.MatchString(entry.Name()) {
			continue
		}
		raw, err := root.ReadFile(filepath.Join("langs", entry.Name()))
		if err != nil || len(raw) > 1<<20 {
			continue
		}
		var data map[string]string
		if json.Unmarshal(raw, &data) != nil {
			continue
		}
		code := strings.TrimSuffix(entry.Name(), ".json")
		packs[code] = data
		names[code] = code
		if n := data["_name"]; n != "" {
			names[code] = n
		}
	}
	return packs, names
}

// resolveTheme 按安全模式与配置选择主题；管理员会话的 ?safe_mode=1 可即时回退默认主题。
func (s *reqState) resolveTheme(kind string) string {
	def := "default"
	optKey := "active_theme"
	if kind == "admin" {
		def = "admin-default"
		optKey = "active_admin_theme"
	}
	forced := s.app.cfg.SafeMode
	if !forced {
		if v, ok := s.queryFirst("safe_mode"); ok && v == "1" && s.isAdmin() {
			forced = true
		}
	}
	if forced {
		return def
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

func (s *reqState) loadThemePack(name string) (*themePack, error) {
	if !themeDirPattern.MatchString(name) {
		return nil, errors.New("invalid theme name")
	}
	dir := filepath.Join(s.app.cfg.ThemeDir, name)
	meta, err := readThemeMeta(dir, name)
	if err != nil {
		return nil, err
	}
	packs, names := loadLangPacks(dir)
	return &themePack{Dir: dir, Slug: name, Meta: meta, Langs: packs, LangNames: names}, nil
}

func matchLangTag(tag string, packs map[string]map[string]string) string {
	re := regexp.MustCompile(`^([a-z]{2})(?:-([a-z]{2}))?`)
	m := re.FindStringSubmatch(strings.ToLower(tag))
	if len(m) < 2 {
		return ""
	}
	if len(m) > 2 && m[2] != "" {
		exact := m[1] + "_" + strings.ToUpper(m[2])
		if _, ok := packs[exact]; ok {
			return exact
		}
	}
	codes := make([]string, 0, len(packs))
	for code := range packs {
		codes = append(codes, code)
	}
	sort.Strings(codes)
	for _, code := range codes {
		if strings.HasPrefix(code, m[1]+"_") {
			return code
		}
	}
	return ""
}

func parseAcceptLanguage(header string, packs map[string]map[string]string) string {
	header = strings.TrimSpace(header)
	if header == "" || len(header) > 512 || len(packs) == 0 {
		return ""
	}
	type pref struct {
		tag string
		q   float64
		idx int
	}
	var prefs []pref
	for i, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		seg := strings.SplitN(part, ";", 2)
		q := 1.0
		if len(seg) > 1 {
			m := regexp.MustCompile(`q=([0-9.]+)`).FindStringSubmatch(seg[1])
			if len(m) == 2 {
				if parsed, err := strconv.ParseFloat(m[1], 64); err == nil {
					q = parsed
				}
			}
		}
		if q <= 0 || math.IsNaN(q) {
			continue
		}
		prefs = append(prefs, pref{tag: strings.TrimSpace(seg[0]), q: q, idx: i})
	}
	sort.SliceStable(prefs, func(i, j int) bool {
		if prefs[i].q == prefs[j].q {
			return prefs[i].idx < prefs[j].idx
		}
		return prefs[i].q > prefs[j].q
	})
	for _, p := range prefs {
		if hit := matchLangTag(p.tag, packs); hit != "" {
			return hit
		}
	}
	return ""
}

type localeState struct {
	Code      string
	Locale    string
	Messages  map[string]string
	Baseline  map[string]string
	Available map[string]string
	Packs     map[string]map[string]string
}

func (s *reqState) frontLocale(pack *themePack) *localeState {
	if s.locale != nil && s.localeCode == pack.Slug {
		return s.locale
	}
	st := &localeState{Packs: pack.Langs, Available: pack.LangNames}
	st.Baseline = pack.Langs["zh_CN"]
	if st.Baseline == nil {
		st.Baseline = map[string]string{}
	}
	if st.Available == nil {
		st.Available = map[string]string{}
	}
	code := ""
	if cookie, err := s.r.Cookie("cb_theme_lang"); err == nil && langCodePattern.MatchString(cookie.Value) {
		if _, ok := pack.Langs[cookie.Value]; ok {
			code = cookie.Value
		}
	}
	if code == "" {
		code = parseAcceptLanguage(s.r.Header.Get("Accept-Language"), pack.Langs)
	}
	if code == "" {
		admin := s.opt("admin_locale", "zh_CN")
		if _, ok := pack.Langs[admin]; ok {
			code = admin
		}
	}
	if code == "" {
		code = "zh_CN"
	}
	st.Code = code
	st.Messages = pack.Langs[code]
	if st.Messages == nil {
		st.Messages = map[string]string{}
	}
	source := st.Messages
	if code == "zh_CN" {
		source = st.Baseline
	}
	if declared := source["_locale"]; declared != "" && regexp.MustCompile(`^[A-Za-z-]+$`).MatchString(declared) {
		st.Locale = declared
	} else {
		st.Locale = strings.ReplaceAll(code, "_", "-")
	}
	s.locale = st
	s.localeCode = pack.Slug
	return st
}

func localeT(st *localeState, key string, args []any, fallback string) string {
	text := ""
	if st != nil {
		if v, ok := st.Messages[key]; ok {
			text = v
		} else if v, ok := st.Baseline[key]; ok {
			text = v
		}
	}
	if text == "" {
		if fallback != "" {
			text = fallback
		} else {
			return key
		}
	}
	argStrings := make([]any, len(args))
	for i, a := range args {
		argStrings[i] = fmt.Sprint(a)
	}
	return msgFormat(text, argStrings...)
}

func (s *reqState) themeT(key string, args []any, fallback string) string {
	s.ensureFrontLocale()
	return localeT(s.currentLocale, key, args, fallback)
}

// ensureFrontLocale 为控制器消息与渲染统一解析主题语言链，避免 POST 反馈回退到错误语言。
func (s *reqState) ensureFrontLocale() {
	if s.currentLocale != nil {
		return
	}
	name := s.resolveTheme("front")
	pack, err := s.loadThemePack(name)
	if err != nil {
		pack, err = s.loadThemePack("default")
		if err != nil {
			s.currentLocale = &localeState{Available: map[string]string{}, Messages: map[string]string{}, Baseline: map[string]string{}, Code: "zh_CN", Locale: "zh-CN"}
			s.activeTheme = "default"
			return
		}
		name = "default"
	}
	s.activeTheme = name
	if name != "default" && s.r.URL.Query().Get("safe_mode") == "0" {
		// 保留真实主题标记，供模板读取。
		s.activeTheme = name
	}
	s.currentLocale = s.frontLocale(pack)
}

func (s *reqState) adminT(key string, args ...any) string {
	if s.adminLocale == nil {
		packs, names := loadLangPacks(filepath.Join(s.app.cfg.ThemeDir, "admin-default"))
		st := &localeState{Packs: packs, Available: names, Baseline: packs["zh_CN"], Messages: map[string]string{}, Code: "zh_CN", Locale: "zh-CN"}
		if st.Baseline == nil {
			st.Baseline = map[string]string{}
		}
		code := s.opt("admin_locale", "zh_CN")
		if _, ok := packs[code]; ok {
			st.Code = code
			st.Messages = packs[code]
			if st.Messages == nil {
				st.Messages = map[string]string{}
			}
		}
		declared := st.Messages["_locale"]
		if code == "zh_CN" || declared == "" {
			declared = st.Baseline["_locale"]
		}
		if declared != "" {
			st.Locale = declared
		}
		s.adminLocale = st
	}
	return localeT(s.adminLocale, key, args, "")
}

// adminMsg 为迁移新增的后台提示提供内置中文兜底，避免语言包缺键时直接暴露语义键。
func adminMsg(s *reqState, key, fallback string, args ...any) string {
	text := s.adminT(key, args...)
	if text == "" || text == key {
		as := make([]any, len(args))
		for i, v := range args {
			as[i] = fmt.Sprint(v)
		}
		return msgFormat(fallback, as...)
	}
	return text
}

// normalizeArgs 支持模板里 themeT "key" (list ...) "fallback" 与 key "fallback" 两种写法。
func normalizeTArgs(rest []any) ([]any, string) {
	if len(rest) == 0 {
		return nil, ""
	}
	fallback := ""
	if s, ok := rest[len(rest)-1].(string); ok {
		fallback = s
		rest = rest[:len(rest)-1]
	}
	if len(rest) == 1 {
		switch a := rest[0].(type) {
		case []any:
			return a, fallback
		case []string:
			out := make([]any, len(a))
			for i := range a {
				out[i] = a[i]
			}
			return out, fallback
		}
	}
	return rest, fallback
}

// trustedHTML 集中标记已完成显式转义或经内核消毒出口处理的受控 HTML 片段；
// gosec G203 无法识别调用前的转义与消毒，豁免仅限此包装函数。
func trustedHTML(s string) template.HTML {
	return template.HTML(s) // #nosec G203 -- 调用方已完成显式转义或消毒（safeHTML 由主题模板显式声明受控片段）
}

// trustedJS 集中输出已做 HEX 转义的模板脚本字面量，理由同上。
func trustedJS(s string) template.JS {
	return template.JS(s) // #nosec G203 -- jsonForScript 已对字符串内容做 HEX 转义
}

func adminSecurityHead(s *reqState) template.HTML {
	token := template.HTMLEscapeString(s.csrfToken())
	return trustedHTML(`<meta name="csrf-token" content="` + token + `"><meta name="admin-request" content="kernel-security-v1">`)
}

func adminSecurityFoot(s *reqState) template.HTML {
	themeName := s.adminTheme
	if themeName == "" {
		themeName = s.resolveTheme("admin")
	}
	src := template.HTMLEscapeString(s.app.themeAssetURL(s, themeName, "admin.js"))
	return trustedHTML(`<script src="` + src + `"></script>`)
}

func csrfField(s *reqState) template.HTML {
	token := template.HTMLEscapeString(s.csrfToken())
	return trustedHTML(`<input type="hidden" name="_csrf" value="` + token + `">`)
}

func passwordConfirmDialog(s *reqState) template.HTML {
	t := template.HTMLEscapeString(adminMsg(s, "admin.auth.confirm_hint", "请输入当前密码以继续"))
	return trustedHTML(`<div id="kernel-password-dialog" class="kernel-password-dialog" hidden role="dialog" aria-modal="true" aria-label="` + t + `">` +
		`<form method="post" class="kernel-password-form" data-kernel-password-form>` + string(csrfField(s)) + `<div class="kernel-dialog-card">` +
		`<div class="kernel-dialog-icon"><i class="layui-icon layui-icon-password"></i></div>` +
		`<h3>` + template.HTMLEscapeString(adminMsg(s, "admin.auth.confirm_title", "安全确认")) + `</h3>` +
		`<p class="kernel-dialog-hint">` + t + `</p>` +
		`<input type="password" class="layui-input" name="current_password" autocomplete="current-password" maxlength="128" required>` +
		`<div class="kernel-dialog-actions"><button type="button" data-kernel-password-cancel class="layui-btn layui-btn-primary">` + template.HTMLEscapeString(s.adminT("admin.common.cancel")) + `</button>` +
		`<button type="submit" class="layui-btn">` + template.HTMLEscapeString(s.adminT("admin.common.confirm")) + `</button></div></div></form></div>`)
}

// jsonForScript 把编码后的字符串内部 HEX 转义，结构引号保持合法 JSON。
func jsonForScript(v any) (template.JS, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	var out bytes.Buffer
	inString := false
	escaped := false
	for _, b := range raw {
		if !inString {
			if b == '"' {
				inString = true
			}
			out.WriteByte(b)
			continue
		}
		if escaped {
			escaped = false
			out.WriteByte(b)
			continue
		}
		if b == '\\' {
			escaped = true
			out.WriteByte(b)
			continue
		}
		if b == '"' {
			inString = false
			out.WriteByte(b)
			continue
		}
		switch b {
		case '<':
			out.WriteString(`\u003c`)
		case '>':
			out.WriteString(`\u003e`)
		case '&':
			out.WriteString(`\u0026`)
		case '\'':
			out.WriteString(`\u0027`)
		case '"':
			out.WriteString(`\u0022`)
		default:
			out.WriteByte(b)
		}
	}
	return trustedJS(out.String()), nil
}

func (s *reqState) baseContext(pageType, title string) map[string]any {
	author := s.siteAuthor()
	site := map[string]any{
		"name": s.opt("site_name", "个人博客"), "motto": s.opt("site_motto", ""),
		"description": s.opt("site_description", ""), "author": author,
		"currentYear": s.app.now().Year(),
	}
	locale := s.currentLocale
	if locale == nil {
		locale = &localeState{Available: map[string]string{}, Messages: map[string]string{}, Baseline: map[string]string{}, Code: "zh_CN", Locale: "zh-CN"}
	}
	user := s.currentUser()
	return map[string]any{
		"site": site, "pageType": pageType, "title": title,
		"pageTitle":   s.pageTitle(title),
		"currentUser": user, "loggedIn": user != nil, "isAdmin": user != nil && user.Role == "admin",
		"csrfToken": s.csrfToken(), "flash": s.flashPull(),
		"locale": locale.Locale, "langCode": locale.Code,
		"availableLangs": locale.Available, "theme": map[string]any{"slug": s.activeTheme, "clientRender": s.clientRender},
		"registerDisabled": s.opt("register_disabled", "0") == "1",
		"navItems":         s.navItems(), "navPages": s.navPages(), "navCategories": s.navCategories(),
		"canonicalPath": s.canonicalRequestPath(), "rewriteEnabled": s.opt("rewrite_enabled", "1") == "1",
	}
}

func (s *reqState) pageTitle(title string) string {
	if title != "" {
		return title + " - " + s.opt("site_name", "个人博客")
	}
	return s.opt("site_name", "个人博客")
}

func (s *reqState) canonicalRequestPath() string {
	raw := s.r.URL.RequestURI()
	if len(raw) > 512 || strings.Contains(raw, "//") || strings.ContainsAny(raw, "\\\r\n\x00") || !strings.HasPrefix(raw, "/") {
		return s.app.basePath() + "/"
	}
	allowed := regexp.MustCompile(`^[A-Za-z0-9/_.?=&%+~\-]+$`)
	if !allowed.MatchString(raw) {
		return s.app.basePath() + "/"
	}
	return raw
}

func (s *reqState) templateFuncs(pack *themePack) template.FuncMap {
	a := s.app
	funcs := template.FuncMap{
		"url":        func(name string, params ...map[string]any) string { return a.urlFor(s, name, firstMap(params)) },
		"adminURL":   a.adminURL,
		"adminBase":  a.adminBaseURL,
		"asset":      a.assetURL,
		"themeAsset": func(path string) string { return a.themeAssetURL(s, pack.Slug, path) },
		"uploadURL":  a.uploadURL,
		"themeT":     func(key string, rest ...any) string { args, fb := normalizeTArgs(rest); return s.themeT(key, args, fb) },
		"adminT":     func(key string, rest ...any) string { args, _ := normalizeTArgs(rest); return s.adminT(key, args...) },
		"themeDate":  s.formatDate,
		"excerptOf":  excerptOf,
		"nl2br": func(v string) template.HTML {
			esc := stdhtml.EscapeString(v)
			esc = strings.ReplaceAll(esc, "\r\n", "\n")
			esc = strings.ReplaceAll(esc, "\n", "<br>")
			return trustedHTML(esc)
		},
		"renderContent":         func(src string) template.HTML { return trustedHTML(s.postContentHook(s.renderMarkdown(src))) },
		"extImg":                func(rawURL, alt string) template.HTML { return trustedHTML(s.extImgTag(rawURL, alt)) },
		"avatarURL":             s.avatarURL,
		"siteAuthor":            s.siteAuthor,
		"navItems":              s.navItems,
		"navPages":              s.navPages,
		"navCategories":         s.navCategories,
		"paginate":              s.paginateHTML,
		"copyrightLine":         s.copyrightLine,
		"themeSetting":          func(key, fallback string) string { return s.themeSetting(key, fallback) },
		"icpNumber":             func() string { return s.themeSetting("icp_number", "") },
		"gonganNumber":          func() string { return s.themeSetting("gongan_number", "") },
		"gonganCode":            gonganCode,
		"csrfField":             func() template.HTML { return csrfField(s) },
		"csrfToken":             s.csrfToken,
		"jsonScript":            func(v any) (template.JS, error) { return jsonForScript(v) },
		"adminSecurityHead":     func() template.HTML { return adminSecurityHead(s) },
		"adminSecurityFoot":     func() template.HTML { return adminSecurityFoot(s) },
		"passwordConfirmDialog": func() template.HTML { return passwordConfirmDialog(s) },
		"doAction":              func(name string, args ...any) template.HTML { return trustedHTML(a.actionHTML(s, name, args...)) },
		"applyFilters":          func(name string, value any, args ...any) any { return a.applyFilterValue(s, name, value, args...) },
		"hasCap":                s.checkCap,
		"isAdmin":               s.isAdmin,
		"formatDateTime":        func(t any) string { return formatDateTimeValue(t, a.currentLocation()) },
		"add":                   func(a, b int) int { return a + b },
		"seq":                   seqInts,
		"list":                  func(v ...any) []any { return v },
		"dict":                  func(kv ...any) map[string]any { return buildDict(kv...) },
		"safeHTML":              func(v string) template.HTML { return trustedHTML(v) },
		"statusLabel":           s.adminStatusLabel,
		"join":                  func(list []string, sep string) string { return strings.Join(list, sep) },
		"maskEmail":             maskEmail,
		"maskPhone":             maskPhone,
	}
	return funcs
}

func firstMap(params []map[string]any) map[string]any {
	if len(params) > 0 {
		return params[0]
	}
	return nil
}

func seqInts(start, end int) []int {
	if end < start {
		return nil
	}
	out := make([]int, 0, end-start+1)
	for i := start; i <= end; i++ {
		out = append(out, i)
	}
	return out
}

func buildDict(kv ...any) map[string]any {
	out := map[string]any{}
	for i := 0; i+1 < len(kv); i += 2 {
		out[fmt.Sprint(kv[i])] = kv[i+1]
	}
	return out
}

func formatDateTimeValue(v any, loc *time.Location) string {
	if loc == nil {
		loc = time.UTC
	}
	switch t := v.(type) {
	case time.Time:
		if t.IsZero() {
			return ""
		}
		return t.In(loc).Format("2006-01-02 15:04:05")
	case string:
		if parsed, err := time.ParseInLocation("2006-01-02 15:04:05", t, loc); err == nil {
			return parsed.Format("2006-01-02 15:04:05")
		}
		return t
	default:
		return fmt.Sprint(v)
	}
}

func (s *reqState) formatDate(v any) string {
	var t time.Time
	switch x := v.(type) {
	case time.Time:
		t = x
	case string:
		t, _ = time.ParseInLocation("2006-01-02 15:04:05", x, s.app.currentLocation())
	}
	if t.IsZero() {
		return ""
	}
	return t.In(s.app.currentLocation()).Format("2006 年 1 月 2 日")
}

func (s *reqState) themeSettings() map[string]string {
	out := map[string]string{}
	raw := s.opt("theme_settings_"+s.activeTheme, "")
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

func (s *reqState) themeSetting(key, fallback string) string {
	if v := s.themeSettings()[key]; v != "" {
		return v
	}
	return fallback
}

func gonganCode(gongan string) string {
	m := regexp.MustCompile(`[0-9]{6,}`).FindString(gongan)
	return m
}

func (s *reqState) copyrightLine() string {
	siteName := s.opt("site_name", "个人博客")
	start := s.opt("site_created_year", strconv.Itoa(s.app.now().Year()))
	current := strconv.Itoa(s.app.now().Year())
	rng := current
	if start != current && start != "" {
		rng = start + "-" + current
	}
	return "© " + rng + " " + siteName + " All rights Reserved."
}

func avatarURLFor(s *reqState, avatar string) string {
	if avatar != "" {
		return s.app.uploadURL(avatar)
	}
	return s.app.assetURL("admin/default-avatar.svg")
}

func (s *reqState) avatarURL(avatar string) string {
	// 用户表存的是 uploads/YYYY/MM/hash.ext 或外部完整路径时只允许站内相对资源。
	if strings.Contains(avatar, "://") || strings.HasPrefix(avatar, "//") || strings.Contains(avatar, "..") {
		return s.app.assetURL("admin/default-avatar.svg")
	}
	return avatarURLFor(s, strings.TrimLeft(avatar, "/"))
}

func (s *reqState) paginateHTML(page, totalPages int, route string, params map[string]any) template.HTML {
	if totalPages <= 1 {
		return ""
	}
	cp := map[string]any{}
	for k, v := range params {
		cp[k] = v
	}
	var b strings.Builder
	b.WriteString(`<nav class="pagination">`)
	urlOf := func(p int) string {
		if route == "post" {
			cp["comment_page"] = p
		} else {
			cp["page"] = p
		}
		u := s.app.urlFor(s, route, cp)
		if route == "post" {
			u += "#comments"
		}
		return u
	}
	if page > 1 {
		b.WriteString(`<a class="page-link" href="` + template.HTMLEscapeString(urlOf(page-1)) + `">« ` + template.HTMLEscapeString(s.themeT("theme.common.page_prev", nil, "上一页")) + `</a>`)
	}
	for i := 1; i <= totalPages; i++ {
		if totalPages > 10 && absInt(i-page) > 3 && i != 1 && i != totalPages {
			if i == 2 || i == totalPages-1 {
				b.WriteString(`<span class="page-dots">…</span>`)
			}
			continue
		}
		if i == page {
			b.WriteString(`<span class="page-link current">` + strconv.Itoa(i) + `</span>`)
		} else {
			b.WriteString(`<a class="page-link" href="` + template.HTMLEscapeString(urlOf(i)) + `">` + strconv.Itoa(i) + `</a>`)
		}
	}
	if page < totalPages {
		b.WriteString(`<a class="page-link" href="` + template.HTMLEscapeString(urlOf(page+1)) + `">` + template.HTMLEscapeString(s.themeT("theme.common.page_next", nil, "下一页")) + ` »</a>`)
	}
	b.WriteString(`</nav>`)
	return trustedHTML(b.String())
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// excerptOf 复刻 PHP 摘要：去代码块、标记与空白后截断。
func excerptOf(markdown string) string {
	text := regexp.MustCompile("(?s)```.*?```").ReplaceAllString(markdown, " ")
	text = regexp.MustCompile("[`*#>\\[\\]!|\\-]+").ReplaceAllString(text, "")
	text = strings.Join(strings.Fields(text), " ")
	return truncateText(text, 150)
}

func (s *reqState) siteAuthor() *User {
	if v, ok := s.cache["siteAuthor"]; ok {
		if u, ok := v.(*User); ok {
			return u
		}
		return nil
	}
	if s.app.db == nil {
		s.cache["siteAuthor"] = nil
		return nil
	}
	row, err := s.app.db.Query("users").Where("role", "=", "admin").Where("status", "=", 1).OrderBy("id", "ASC").First(s.ctx, "id", "username", "nickname", "avatar", "signature")
	if err != nil {
		s.app.logError("load site author failed", err)
		s.cache["siteAuthor"] = nil
		return nil
	}
	u := userFromRow(row)
	s.cache["siteAuthor"] = u
	return u
}

func (s *reqState) navPages() []map[string]any {
	if v, ok := s.cache["navPages"].([]map[string]any); ok {
		return v
	}
	// 与 navContains 保持一致：nav_page_ids 是 JSON 数字数组，统一交给 parseNavIDs 解析。
	ids := parseNavIDs(s.opt("nav_page_ids", ""))
	out := []map[string]any{}
	if len(ids) > 0 && s.app.db != nil {
		vals := make([]any, len(ids))
		for i, id := range ids {
			vals[i] = id
		}
		rows, err := s.app.db.Query("posts").Where("is_page", "=", 1).Where("status", "=", "published").WhereIn("id", vals).OrderBy("created_at", "ASC").Select(s.ctx, "id", "title", "slug")
		if err != nil {
			s.app.logError("load nav pages failed", err)
		}
		for _, r := range rows {
			id := r.Int64("id")
			if id < 0 {
				continue
			}
			out = append(out, map[string]any{"id": uint64(id), "title": r.Str("title"), "slug": r.Str("slug")})
		}
	}
	s.cache["navPages"] = out
	return out
}

func (s *reqState) navCategories() []map[string]any {
	if v, ok := s.cache["navCategories"].([]map[string]any); ok {
		return v
	}
	if s.app.db == nil {
		out := []map[string]any{}
		s.cache["navCategories"] = out
		return out
	}
	rows, err := s.app.db.Query("categories").OrderBy("sort", "ASC").OrderBy("id", "ASC").Select(s.ctx, "id", "name", "slug")
	if err != nil {
		s.app.logError("load nav categories failed", err)
		return []map[string]any{}
	}
	counts, err := s.app.db.Query("posts").Where("status", "=", "published").Where("is_page", "=", 0).CountsBy(s.ctx, "category_id")
	if err != nil {
		s.app.logError("count nav categories failed", err)
	}
	out := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		id := r.Int64("id")
		if id < 0 {
			continue
		}
		out = append(out, map[string]any{"id": uint64(id), "name": r.Str("name"), "slug": r.Str("slug"), "count": counts[strconv.FormatInt(id, 10)]})
	}
	s.cache["navCategories"] = out
	return out
}

func (s *reqState) navItems() []map[string]any {
	if v, ok := s.cache["navItems"].([]map[string]any); ok {
		return v
	}
	raw := s.opt("nav_items", "")
	out := []map[string]any{}
	if raw != "" {
		var rows []map[string]any
		if json.Unmarshal([]byte(raw), &rows) == nil {
			for _, row := range rows {
				title, _ := row["title"].(string)
				u, _ := row["url"].(string)
				if title == "" {
					continue
				}
				children := []map[string]any{}
				if cs, ok := row["children"].([]any); ok {
					for _, rawChild := range cs {
						ch, ok := rawChild.(map[string]any)
						if !ok {
							continue
						}
						ct, _ := ch["title"].(string)
						cu, _ := ch["url"].(string)
						if ct != "" && cu != "" {
							children = append(children, map[string]any{"title": ct, "url": cu})
						}
					}
				}
				if u == "" && len(children) == 0 {
					continue
				}
				out = append(out, map[string]any{"title": title, "url": u, "children": children})
			}
		}
	}
	s.cache["navItems"] = out
	return out
}

func (s *reqState) renderPage(view string, ctx map[string]any) {
	html, err := s.renderFront(view, ctx)
	if err != nil {
		s.app.logError("render front page failed", err)
		// 渲染失败时直接返回会留下默认的 200 空响应，访客只看到白屏；
		// 这里显式返回 500，且只给通用提示，避免把模板路径等内部信息泄露出去。
		s.w.Header().Set("Content-Type", "text/html; charset=utf-8")
		s.w.WriteHeader(http.StatusInternalServerError)
		_, _ = s.w.Write([]byte("服务器内部错误，请稍后再试"))
		return
	}
	// 只有渲染成功后才写 200 响应头与正文，失败分支不会留下半截成功响应。
	s.w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = s.w.Write(html) // #nosec G705 -- 模板输出经 html/template 自动转义与内核消毒出口，不含未消毒输入
}

func (s *reqState) renderFront(view string, ctx map[string]any) ([]byte, error) {
	themeName := s.resolveTheme("front")
	html, err := s.executeFrontTheme(themeName, view, ctx)
	if err == nil {
		return html, nil
	}
	s.app.logError("front theme render failed", err)
	if s.app.db != nil {
		s.audit("template", "template.render.failed", "fail", map[string]any{"theme": themeName, "view": view, "reason": "render_failed"})
	}
	if themeName != "default" {
		fallback, ferr := s.executeFrontTheme("default", view, ctx)
		if ferr == nil {
			return fallback, nil
		}
		return nil, fmt.Errorf("theme %s and fallback: %w / %v", themeName, err, ferr)
	}
	return nil, err
}

func (s *reqState) executeFrontTheme(themeName, view string, ctx map[string]any) ([]byte, error) {
	pack, err := s.loadThemePack(themeName)
	if err != nil {
		return nil, err
	}
	if pack.Meta.Type != "" && pack.Meta.Type != "front" {
		return nil, errors.New("theme type mismatch")
	}
	s.activeTheme = themeName
	s.currentLocale = s.frontLocale(pack)
	if ctx == nil {
		ctx = map[string]any{}
	}
	base := s.baseContext(stringValue(ctx["pageType"]), stringValue(ctx["title"]))
	for k, v := range base {
		if _, exists := ctx[k]; !exists {
			ctx[k] = v
		}
	}
	tpl := template.New("root").Funcs(s.templateFuncs(pack))
	tplDir := filepath.Join(pack.Dir, "templates")
	entries, err := os.ReadDir(tplDir)
	if err != nil {
		return nil, err
	}
	tplRoot, err := os.OpenRoot(tplDir)
	if err != nil {
		return nil, err
	}
	defer tplRoot.Close()
	loaded := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".html") {
			continue
		}
		raw, err := tplRoot.ReadFile(entry.Name())
		if err != nil {
			return nil, err
		}
		if _, err := tpl.New(entry.Name()).Parse(string(raw)); err != nil {
			return nil, fmt.Errorf("parse %s: %w", entry.Name(), err)
		}
		loaded++
	}
	if loaded == 0 {
		return nil, errors.New("theme has no templates")
	}
	fileName := view + ".html"
	if tpl.Lookup(fileName) == nil {
		if view == "plugin_page" {
			// plugin_page 缺失时交给 renderFront 回退默认主题的同视图，不能静默退成 index 首页。
			return nil, fmt.Errorf("theme %s missing template %s", themeName, fileName)
		}
		fileName = "index.html"
	}
	var buf bytes.Buffer
	if err := tpl.ExecuteTemplate(&buf, fileName, ctx); err != nil {
		return nil, fmt.Errorf("execute %s: %w", fileName, err)
	}
	return buf.Bytes(), nil
}

func stringValue(v any) string {
	s, _ := v.(string)
	return s
}

// validateAdminTheme 是后台主题启用前的静态安全检查；缺少任一安全组件调用即拒绝。
func (a *App) validateAdminTheme(dir string) error {
	requiredAll := []string{"csrfField", "passwordConfirmDialog", "adminSecurityHead", "adminSecurityFoot"}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("missing %s", "templates/layout.html")
	}
	defer root.Close()
	contents := map[string]string{}
	for _, rel := range []string{"templates/layout.html"} {
		raw, err := root.ReadFile(filepath.FromSlash(rel))
		if err != nil {
			return fmt.Errorf("missing %s", rel)
		}
		contents[rel] = string(raw)
	}
	all := contents["templates/layout.html"]
	for _, fn := range requiredAll {
		if !templateInvokes(all, fn) {
			return fmt.Errorf("admin theme missing required security component: %s", fn)
		}
	}
	if issue := adminTemplateInlineScriptIssue(all); issue != "" {
		return fmt.Errorf("admin theme layout uses disallowed %s: CSP forbids inline executable scripts", issue)
	}
	pagesDir, err := root.Open(filepath.Join("templates", "pages"))
	if err != nil {
		return errors.New("admin theme has no pages")
	}
	pages, err := pagesDir.ReadDir(-1)
	_ = pagesDir.Close()
	if err != nil || len(pages) == 0 {
		return errors.New("admin theme has no pages")
	}
	for _, page := range pages {
		if page.IsDir() || !strings.HasSuffix(page.Name(), ".html") {
			continue
		}
		raw, err := root.ReadFile(filepath.Join("templates", "pages", page.Name()))
		if err != nil {
			return err
		}
		text := string(raw)
		if issue := adminTemplateInlineScriptIssue(text); issue != "" {
			return fmt.Errorf("admin page %s uses disallowed %s: CSP forbids inline executable scripts", page.Name(), issue)
		}
		if strings.Contains(strings.ToLower(text), `<form method="post"`) && !templateInvokes(text, "csrfField") {
			return fmt.Errorf("admin page %s has a form without csrfField", page.Name())
		}
	}
	if compDir, err := root.Open(filepath.Join("templates", "components")); err == nil {
		comps, readErr := compDir.ReadDir(-1)
		_ = compDir.Close()
		if readErr == nil {
			for _, comp := range comps {
				if comp.IsDir() || !strings.HasSuffix(comp.Name(), ".html") {
					continue
				}
				raw, err := root.ReadFile(filepath.Join("templates", "components", comp.Name()))
				if err != nil {
					return err
				}
				if issue := adminTemplateInlineScriptIssue(string(raw)); issue != "" {
					return fmt.Errorf("admin component %s uses disallowed %s: CSP forbids inline executable scripts", comp.Name(), issue)
				}
			}
		}
	}
	return nil
}

func adminAttrValue(attrs string, pattern *regexp.Regexp) (string, bool) {
	m := pattern.FindStringSubmatch(attrs)
	if m == nil {
		return "", false
	}
	for _, g := range m[1:] {
		if g != "" {
			return g, true
		}
	}
	return "", true
}

// adminTemplateInlineScriptIssue 静态识别后台模板依赖内联可执行脚本的写法；
// 严格 CSP 只允许 script-src 'self'，这类模板即使启用也会在浏览器端失效。
func adminTemplateInlineScriptIssue(text string) string {
	for _, m := range adminScriptTagPattern.FindAllStringSubmatch(text, -1) {
		attrs := m[1]
		if src, ok := adminAttrValue(attrs, adminScriptSrcAttr); ok && strings.TrimSpace(src) != "" {
			continue
		}
		typ, _ := adminAttrValue(attrs, adminScriptTypeAttr)
		switch strings.ToLower(strings.TrimSpace(typ)) {
		case "application/json", "application/ld+json", "text/template", "text/plain":
			continue
		}
		return "inline <script>"
	}
	for _, tag := range adminHTMLTagPattern.FindAllString(text, -1) {
		if adminInlineEventPattern.MatchString(tag) {
			return "inline event handler"
		}
	}
	return ""
}

func templateInvokes(text, fn string) bool {
	re := regexp.MustCompile(`\{\{[-\s]*(?:if\s+.*\s+)?` + regexp.QuoteMeta(fn) + `\b`)
	return re.MatchString(text)
}
