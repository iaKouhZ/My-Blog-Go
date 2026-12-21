package app

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"html"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"myblog/internal/store"
)

const externalMaxHosts = 32

var (
	strictHostPattern = regexp.MustCompile(`^(?:\*\.)?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.?$`)
	hostNamePattern   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
	extIDPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
)

func (s *reqState) imgHosts() []string {
	if v, ok := s.cache["imgHosts"].([]string); ok {
		return v
	}
	hosts := s.configuredImgHosts()
	for _, slug := range s.extActiveSlugs("plugin") {
		decl := s.app.imgDeclaration("plugin", slug)
		if decl.Valid && s.imgIsApproved("plugin", slug, decl.Digest) {
			hosts = append(hosts, s.imgApprovedSelection("plugin", slug, decl)...)
		}
	}
	hosts = append(hosts, s.wasmExtMediaHosts()...)
	theme := s.resolveTheme("front")
	decl := s.app.imgDeclaration("theme", theme)
	if decl.Valid && s.imgIsApproved("theme", theme, decl.Digest) {
		hosts = append(hosts, s.imgApprovedSelection("theme", theme, decl)...)
	}
	hosts = sanitizeHostList(hosts)
	s.cache["imgHosts"] = hosts
	return hosts
}

func (s *reqState) configuredImgHosts() []string {
	var raw []string
	if v := s.opt("img_ext_hosts", ""); v != "" {
		_ = json.Unmarshal([]byte(v), &raw)
	}
	return sanitizeHostList(raw)
}

func (a *App) extensionDir(kind, id string) string {
	if !extIDPattern.MatchString(id) {
		return ""
	}
	if kind == "plugin" {
		if root, err := os.OpenRoot(a.cfg.PluginDir); err == nil {
			st, statErr := root.Stat(id)
			_ = root.Close()
			if statErr == nil && st.IsDir() {
				return filepath.Join(a.cfg.PluginDir, id)
			}
		}
		return ""
	}
	if kind == "theme" {
		if root, err := os.OpenRoot(a.cfg.ThemeDir); err == nil {
			_, statErr := root.Stat(filepath.Join(id, "theme.json"))
			_ = root.Close()
			if statErr == nil {
				return filepath.Join(a.cfg.ThemeDir, id)
			}
		}
	}
	return ""
}

type imgDeclaration struct {
	Valid  bool
	Hosts  []string
	Digest string
}

func hostJSON(hosts []string) string {
	if hosts == nil {
		hosts = []string{}
	}
	b, _ := json.Marshal(hosts)
	return string(b)
}

func (a *App) imgDeclaration(kind, id string) imgDeclaration {
	invalid := imgDeclaration{}
	dir := a.extensionDir(kind, id)
	if dir == "" {
		// 编译进二进制的 L1 模块没有磁盘目录，其声明等价于有效的空主机清单。
		if kind == "plugin" {
			if _, ok := a.builtinModules[id]; ok {
				sum := sha256.Sum256([]byte(kind + "\x00" + id + "\x00[]"))
				return imgDeclaration{Valid: true, Hosts: []string{}, Digest: hex.EncodeToString(sum[:])}
			}
		}
		return invalid
	}
	hosts := []string{}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return invalid
	}
	defer root.Close()
	const mediaFile = "external-media.json"
	if info, err := root.Stat(mediaFile); err == nil {
		if !info.Mode().IsRegular() || info.Size() > 32768 {
			return invalid
		}
		raw, err := root.ReadFile(mediaFile)
		if err != nil || len(raw) > 32768 {
			return invalid
		}
		var data struct {
			ImgHosts *[]json.RawMessage `json:"img_hosts"`
		}
		if err := json.Unmarshal(raw, &data); err != nil || data.ImgHosts == nil || len(*data.ImgHosts) > externalMaxHosts {
			return invalid
		}
		for _, item := range *data.ImgHosts {
			var val string
			if json.Unmarshal(item, &val) != nil {
				return invalid
			}
			host := strictHost(val)
			if host == "" {
				return invalid
			}
			if !containsString(hosts, host) {
				hosts = append(hosts, host)
			}
		}
		sort.Strings(hosts)
	}
	sum := sha256.Sum256([]byte(kind + "\x00" + id + "\x00" + hostJSON(hosts)))
	return imgDeclaration{Valid: true, Hosts: hosts, Digest: hex.EncodeToString(sum[:])}
}

func containsString(list []string, item string) bool {
	for _, v := range list {
		if v == item {
			return true
		}
	}
	return false
}

func (s *reqState) imgSelectionKey(kind, id string) string {
	legacy := "plugin_" + id + "_img_hosts"
	if kind == "plugin" && len(legacy) <= 64 {
		return legacy
	}
	sum := sha256.Sum256([]byte(id))
	return "img_hosts_" + kind + "_" + hex.EncodeToString(sum[:])[:40]
}

func imgApprovalKey(kind, id string) string {
	sum := sha256.Sum256([]byte(id))
	return "img_approval_" + kind + "_" + hex.EncodeToString(sum[:])[:40]
}

func splitHostText(raw string) []string {
	return regexp.MustCompile(`[\r\n,;]+`).Split(raw, -1)
}

func intersectHosts(a, b []string) []string {
	out := []string{}
	for _, v := range a {
		if containsString(b, v) {
			out = append(out, v)
		}
	}
	return out
}

func (s *reqState) imgSelection(kind, id string, declared []string) []string {
	key := s.imgSelectionKey(kind, id)
	raw, exists := s.opts[key]
	if !exists {
		return append([]string{}, declared...)
	}
	return intersectHosts(declared, sanitizeHostList(splitHostText(raw)))
}

func (s *reqState) imgIsApproved(kind, id, digest string) bool {
	raw := s.opt(imgApprovalKey(kind, id), "")
	if raw == "" || digest == "" {
		return false
	}
	var saved struct {
		Digest string   `json:"digest"`
		Hosts  []string `json:"hosts"`
	}
	if json.Unmarshal([]byte(raw), &saved) != nil || saved.Hosts == nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(saved.Digest), []byte(digest)) == 1
}

func (s *reqState) imgApprovedSelection(kind, id string, decl imgDeclaration) []string {
	raw := s.opt(imgApprovalKey(kind, id), "")
	var saved struct {
		Hosts []string `json:"hosts"`
	}
	approved := []string{}
	if json.Unmarshal([]byte(raw), &saved) == nil {
		approved = sanitizeHostList(saved.Hosts)
	}
	return intersectHosts(s.imgSelection(kind, id, decl.Hosts), approved)
}

func (s *reqState) imgApprovalSecret() string {
	if s.sess.ImgApprovalSecret == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			s.app.logError("approval secret generation failed", err)
			return ""
		}
		s.sess.ImgApprovalSecret = hex.EncodeToString(buf)
	}
	return s.sess.ImgApprovalSecret
}

func (s *reqState) imgApprovalToken(kind, id, digest string, declared []string) string {
	secret := s.imgApprovalSecret()
	if secret == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(kind + "\x00" + id + "\x00" + digest + "\x00" + hostJSON(declared)))
	return hex.EncodeToString(mac.Sum(nil))
}

type imgApprovalInfo struct {
	Valid    bool
	Hosts    []string
	Selected []string
	Digest   string
	Token    string
	Approved bool
}

func (s *reqState) imgApprovalInfo(kind, id string) imgApprovalInfo {
	decl := s.app.imgDeclaration(kind, id)
	info := imgApprovalInfo{Valid: decl.Valid, Hosts: decl.Hosts, Digest: decl.Digest}
	if decl.Valid {
		info.Approved = s.imgIsApproved(kind, id, decl.Digest)
		if info.Approved {
			info.Selected = s.imgApprovedSelection(kind, id, decl)
		} else {
			// 未批准时默认预填清单静态声明的全部主机，管理员可再改为声明子集。
			info.Selected = append([]string{}, decl.Hosts...)
		}
		info.Token = s.imgApprovalToken(kind, id, decl.Digest, decl.Hosts)
	}
	if info.Hosts == nil {
		info.Hosts = []string{}
	}
	if info.Selected == nil {
		info.Selected = []string{}
	}
	return info
}

// validateImgApproval 接受声明主机的任意子集，但令牌与会话、声明摘要、完整声明主机绑定。
func (s *reqState) validateImgApproval(kind, id, token, text string) ([]string, bool) {
	decl := s.app.imgDeclaration(kind, id)
	if !decl.Valid || len(token) != 64 || len(text) > 12000 {
		return nil, false
	}
	expected := s.imgApprovalToken(kind, id, decl.Digest, decl.Hosts)
	if subtle.ConstantTimeCompare([]byte(token), []byte(expected)) != 1 {
		return nil, false
	}
	hosts := []string{}
	for _, part := range splitHostText(text) {
		if strings.TrimSpace(part) == "" {
			continue
		}
		host := strictHost(part)
		if host == "" || !containsString(decl.Hosts, host) {
			return nil, false
		}
		if !containsString(hosts, host) {
			hosts = append(hosts, host)
		}
	}
	sort.Strings(hosts)
	return hosts, true
}

func (s *reqState) saveImgApproval(kind, id, token, text string) bool {
	sum := sha256.Sum256([]byte(kind + "\x00" + id))
	lock := "img_approval_" + hex.EncodeToString(sum[:])[:40]
	ok := false
	err := s.app.db.WithLock(s.ctx, lock, 5, func() error {
		hosts, valid := s.validateImgApproval(kind, id, token, text)
		if !valid {
			return nil
		}
		decl := s.app.imgDeclaration(kind, id)
		if !decl.Valid {
			return nil
		}
		approval := struct {
			Digest string   `json:"digest"`
			Hosts  []string `json:"hosts"`
		}{decl.Digest, hosts}
		encoded, err := json.Marshal(approval)
		if err != nil {
			return err
		}
		settingsKey := s.imgSelectionKey(kind, id)
		// Option 写入使用同一事务，避免选择和批准快照只落一半。
		txErr := s.app.db.WithTx(s.ctx, func(tx *store.Tx) error {
			if _, err := tx.Query("options").Upsert(s.ctx, map[string]any{"option_key": settingsKey, "option_value": strings.Join(hosts, "\n")}, []string{"option_value"}); err != nil {
				return err
			}
			if _, err := tx.Query("options").Upsert(s.ctx, map[string]any{"option_key": imgApprovalKey(kind, id), "option_value": string(encoded)}, []string{"option_value"}); err != nil {
				return err
			}
			return nil
		})
		if txErr != nil {
			return txErr
		}
		s.opts[settingsKey] = strings.Join(hosts, "\n")
		s.opts[imgApprovalKey(kind, id)] = string(encoded)
		delete(s.cache, "imgHosts")
		ok = true
		return nil
	})
	if err != nil {
		s.app.logError("save image approval failed", err)
		return false
	}
	return ok
}

func strictHost(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 253 || !strictHostPattern.MatchString(strings.ToLower(value)) {
		return ""
	}
	host := normalizeHost(value)
	if host == "" {
		return ""
	}
	// strictHost 还会再检查一次最终形态，拒绝尾部多点或非法前缀。
	if !strictHostPattern.MatchString(strings.ToLower(host)) {
		return ""
	}
	return host
}

// normalizeHost 只接受精确域名或 *.example.com；拒绝 IP、端口、路径、userinfo 与 localhost。
func normalizeHost(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" {
		return ""
	}
	if strings.Contains(value, "://") {
		u, err := url.Parse(value)
		if err != nil || u.Host == "" || u.User != nil || u.Port() != "" {
			return ""
		}
		value = u.Hostname()
	}
	host := strings.TrimRight(value, ".")
	if host == "" || len(host) > 253 {
		return ""
	}
	wildcard := false
	if strings.HasPrefix(host, "*.") {
		wildcard = true
		host = host[2:]
	}
	if !hostNamePattern.MatchString(host) || net.ParseIP(host) != nil || host == "localhost" {
		return ""
	}
	if wildcard {
		return "*." + host
	}
	return host
}

func sanitizeHostList(list []string) []string {
	out := []string{}
	for _, item := range list {
		host := normalizeHost(item)
		if host != "" && !containsString(out, host) {
			out = append(out, host)
			if len(out) >= externalMaxHosts {
				break
			}
		}
	}
	return out
}

func (s *reqState) imgURLAllowed(raw string) bool {
	if raw == "" || strings.Contains(raw, "\\") {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] == 0x7f {
			return false
		}
	}
	if !strings.HasPrefix(strings.ToLower(raw), "https://") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil || u.Port() != "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, "*") || normalizeHost(host) != host {
		return false
	}
	for _, rule := range s.imgHosts() {
		if strings.HasPrefix(rule, "*.") {
			suffix := rule[1:]
			if len(host) > len(suffix) && strings.HasSuffix(host, suffix) {
				return true
			}
		} else if host == rule {
			return true
		}
	}
	return false
}

func (s *reqState) cspHeader() string {
	sources := []string{"'self'", "data:"}
	for _, rule := range s.imgHosts() {
		sources = append(sources, "https://"+rule)
	}
	return "default-src 'self'; img-src " + strings.Join(sources, " ") + "; style-src 'self'; script-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
}

func (s *reqState) extImgTag(raw, alt string) string {
	if !s.imgURLAllowed(raw) {
		return ""
	}
	return `<img src="` + html.EscapeString(raw) + `" alt="` + html.EscapeString(alt) + `" referrerpolicy="no-referrer" loading="lazy" decoding="async">`
}

// extActiveSlugs 返回已启用的指定类型扩展；主题仅返回当前前台主题。
func (s *reqState) extActiveSlugs(kind string) []string {
	if kind == "theme" {
		return []string{s.resolveTheme("front")}
	}
	out := []string{}
	for _, slug := range s.optJSONStrings("active_plugins") {
		if extIDPattern.MatchString(slug) && s.app.pluginExists(slug) {
			out = append(out, slug)
		}
	}
	return out
}

func (a *App) pluginExists(slug string) bool {
	if _, ok := a.builtinModules[slug]; ok {
		return true
	}
	if !extIDPattern.MatchString(slug) {
		return false
	}
	root, err := os.OpenRoot(a.cfg.PluginDir)
	if err != nil {
		return false
	}
	defer root.Close()
	st, err := root.Stat(slug)
	return err == nil && st.IsDir()
}
