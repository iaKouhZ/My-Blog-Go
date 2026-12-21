package app

import (
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// pluginAsset 描述单个由内核注入的前台插件静态资源。
type pluginAsset struct {
	Slug string
	Rel  string
	URL  string
}

// pluginAssetBundle 按 CSS/JS 分开保存当前请求可见的插件自有资源。
type pluginAssetBundle struct {
	CSS []pluginAsset
	JS  []pluginAsset
}

const (
	pluginAssetMaxPerPlugin = 64
	pluginAssetMaxTotal     = 256
	pluginAssetMaxPathLen   = 200
	pluginAssetMaxDepth     = 8
	pluginAssetCacheKey     = "pluginAssets"
)

type pluginAssetFile struct {
	rel     string
	kind    string
	modTime int64
}

// activePluginAssets 返回当前请求启用的插件自有 CSS/JS；结果缓存在 reqState.cache 中，
// 同一请求内的模板多次触发 front_head/front_footer 不会重复扫描或重复验签。
func (s *reqState) activePluginAssets() *pluginAssetBundle {
	if s == nil || s.app == nil {
		return &pluginAssetBundle{}
	}
	if s.cache != nil {
		if v, ok := s.cache[pluginAssetCacheKey].(*pluginAssetBundle); ok && v != nil {
			return v
		}
	}
	bundle := s.app.discoverPluginAssets(s)
	if s.cache == nil {
		s.cache = map[string]any{}
	}
	s.cache[pluginAssetCacheKey] = bundle
	return bundle
}

// discoverPluginAssets 只扫描 active_plugins 中真实存在、非内置、slug 合法的插件目录；
// 只有发现 .css/.js 时才校验包签名，避免“无资源的插件拖慢请求”或跳过签名门禁。
func (a *App) discoverPluginAssets(s *reqState) *pluginAssetBundle {
	out := &pluginAssetBundle{}
	if a == nil || s == nil || a.cfg.PluginDir == "" {
		return out
	}
	seen := map[string]bool{}
	slugs := make([]string, 0, 8)
	// 以插件根目录为边界校验 slug 目录，避免拼接路径或插件目录符号链接逃逸。
	pluginRoot, err := os.OpenRoot(a.cfg.PluginDir)
	if err != nil {
		return out
	}
	defer pluginRoot.Close()
	for _, slug := range s.optJSONStrings("active_plugins") {
		if seen[slug] {
			continue
		}
		seen[slug] = true
		if !pluginSlugPattern.MatchString(slug) {
			continue
		}
		if _, builtin := a.builtinModules[slug]; builtin {
			continue
		}
		info, err := pluginRoot.Lstat(slug)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		slugs = append(slugs, slug)
	}
	sort.Strings(slugs)
	required := s.signatureRequired()
	total := 0
	for _, slug := range slugs {
		if total >= pluginAssetMaxTotal {
			break
		}
		dir := filepath.Join(a.cfg.PluginDir, slug)
		files := collectPluginAssetFiles(pluginRoot, filepath.Join(slug, "assets"))
		if len(files) == 0 {
			// 没有待注入资源时不做签名检查：未签名的普通 L2/L1 插件不会被误伤。
			continue
		}
		// L2/L3 插件自带的 JS/CSS 同样属于包内容；默认仅签名包模式下未签名或无效签名一律不注入，
		// 管理员显式关闭 require_signed_packages 后仅“未签名”放行，携带无效签名仍拒绝。
		state := a.inspectPackageSignature("plugin", slug, dir, required)
		if !acceptPackageSignature(state) {
			continue
		}
		for _, f := range files {
			if total >= pluginAssetMaxTotal {
				break
			}
			asset := pluginAsset{Slug: slug, Rel: f.rel, URL: a.pluginAssetURL(slug, f.rel, f.modTime)}
			if f.kind == "css" {
				out.CSS = append(out.CSS, asset)
			} else {
				out.JS = append(out.JS, asset)
			}
			total++
		}
	}
	return out
}

func (a *App) pluginAssetURL(slug, rel string, modTime int64) string {
	segments := strings.Split(rel, "/")
	escaped := make([]string, 0, len(segments))
	for _, seg := range segments {
		escaped = append(escaped, url.PathEscape(seg))
	}
	out := a.basePath() + "/plugins/" + url.PathEscape(slug) + "/assets/" + strings.Join(escaped, "/")
	if modTime > 0 {
		out += "?v=" + strconv.FormatInt(modTime, 10)
	}
	return out
}

// collectPluginAssetFiles 遍历插件 assets 目录，只保留普通 .css/.js 文件。
// base 是相对 root 的 assets 目录；隐藏段/路径穿越/符号链接/特殊文件/超长路径/超限数量一律跳过，
// 结果按相对路径字典序稳定排序。
func collectPluginAssetFiles(root *os.Root, base string) []pluginAssetFile {
	info, err := root.Lstat(base)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	files := []pluginAssetFile{}
	var walk func(dirRel, relPrefix string, depth int)
	walk = func(dirRel, relPrefix string, depth int) {
		if depth > pluginAssetMaxDepth || len(files) >= pluginAssetMaxPerPlugin {
			return
		}
		dirFile, err := root.Open(dirRel)
		if err != nil {
			return
		}
		entries, readErr := dirFile.ReadDir(-1)
		if closeErr := dirFile.Close(); readErr != nil || closeErr != nil {
			return
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			if len(files) >= pluginAssetMaxPerPlugin {
				return
			}
			name := entry.Name()
			if !safePluginAssetSegment(name) {
				continue
			}
			rel := name
			if relPrefix != "" {
				rel = relPrefix + "/" + name
			}
			if len(rel) > pluginAssetMaxPathLen {
				continue
			}
			childRel := filepath.Join(dirRel, name)
			st, err := root.Lstat(childRel)
			if err != nil || st.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if st.IsDir() {
				walk(childRel, rel, depth+1)
				continue
			}
			if !st.Mode().IsRegular() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(name))
			if ext != ".css" && ext != ".js" {
				continue
			}
			files = append(files, pluginAssetFile{rel: rel, kind: strings.TrimPrefix(ext, "."), modTime: st.ModTime().Unix()})
		}
	}
	walk(base, "", 0)
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })
	return files
}

// safePluginAssetSegment 只接受不含隐藏/穿越语义的保守文件名字符集；
// 其余字符可能导致静态路由归一化差异，直接跳过而不是尝试转义。
func safePluginAssetSegment(name string) bool {
	if name == "" || name == "." || name == ".." || strings.HasPrefix(name, ".") || len(name) > 128 {
		return false
	}
	if strings.Contains(name, "..") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return true
}
