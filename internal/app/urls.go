package app

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func (a *App) basePath() string {
	return strings.TrimRight(a.cfg.BasePath, "/")
}

func intParam(params map[string]any, key string) int {
	if params == nil {
		return 0
	}
	switch v := params[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case uint64:
		return int(v)
	case uint:
		return int(v)
	case string:
		n, _ := strconv.Atoi(v)
		return n
	case nil:
		return 0
	default:
		n, _ := strconv.Atoi(fmt.Sprint(v))
		return n
	}
}

func stringParam(params map[string]any, key string) string {
	if params == nil || params[key] == nil {
		return ""
	}
	if v, ok := params[key].(string); ok {
		return v
	}
	return fmt.Sprint(params[key])
}

// urlFor 是全站唯一站内链接生成器；切换伪静态与 ?r= 兼容模式不会破坏已有链接。
func (a *App) urlFor(s *reqState, name string, params map[string]any) string {
	base := a.basePath()
	if name == "admin" {
		return a.adminURL(stringParam(params, "m"))
	}
	var path string
	query := url.Values{}
	switch name {
	case "custom":
		customPath := stringParam(params, "path")
		if customPath == "" || strings.HasPrefix(customPath, "/") || strings.Contains(customPath, "..") || strings.ContainsAny(customPath, "?#\\") {
			customPath = ""
		}
		path = "/" + customPath
	case "home":
		page := intParam(params, "page")
		if page > 1 {
			path = "/page/" + strconv.Itoa(page)
		} else {
			path = "/"
		}
	case "post":
		slug := stringParam(params, "slug")
		key := slug
		if key == "" {
			key = strconv.Itoa(intParam(params, "id"))
		}
		path = "/post/" + key + ".html"
		for _, k := range []string{"comment_page", "edit_comment"} {
			if n := intParam(params, k); n > 0 {
				query.Set(k, strconv.Itoa(n))
			}
		}
	case "page":
		slug := stringParam(params, "slug")
		key := slug
		if key == "" {
			key = strconv.Itoa(intParam(params, "id"))
		}
		path = "/page/" + key + ".html"
	case "category":
		path = "/category/" + stringParam(params, "slug")
		if page := intParam(params, "page"); page > 1 {
			path += "/page/" + strconv.Itoa(page)
		}
	case "author":
		path = "/author/" + strconv.Itoa(intParam(params, "id"))
		if page := intParam(params, "page"); page > 1 {
			path += "/page/" + strconv.Itoa(page)
		}
	case "search":
		path = "/search"
		if q := stringParam(params, "q"); q != "" {
			query.Set("q", q)
		}
		if page := intParam(params, "page"); page > 1 {
			query.Set("page", strconv.Itoa(page))
		}
	case "lang_switch":
		path = "/lang/" + stringParam(params, "code")
		if redirect := stringParam(params, "redirect"); redirect != "" {
			query.Set("redirect", redirect)
		}
	case "login", "register", "forgot", "logout", "comment_save", "comment_update", "comment_delete", "verify_send":
		path = "/" + strings.ReplaceAll(name, "_", "/")
	default:
		path = "/"
	}
	rewrite := true
	if s != nil {
		rewrite = s.opt("rewrite_enabled", "1") == "1"
	}
	var out string
	if rewrite {
		out = base + path
	} else {
		r := strings.TrimPrefix(path, "/")
		if r == "" {
			out = base + "/"
		} else {
			out = base + "/index.php?r=" + url.QueryEscape(r)
		}
	}
	if encoded := query.Encode(); encoded != "" {
		if strings.Contains(out, "?") {
			out += "&" + encoded
		} else {
			out += "?" + encoded
		}
	}
	return out
}

func (a *App) adminURL(m string) string {
	action := strings.TrimSpace(m)
	query := ""
	if i := strings.IndexAny(action, "&?"); i >= 0 {
		action, query = action[:i], strings.TrimLeft(action[i+1:], "&?")
	}
	action = strings.Trim(action, "/")
	if action == "" {
		return a.basePath() + "/admin"
	}
	out := a.basePath() + "/admin/" + action
	if query != "" {
		out += "?" + query
	}
	return out
}

func (a *App) adminBaseURL() string {
	return a.basePath() + "/admin"
}

func (a *App) assetURL(path string) string {
	path = strings.TrimLeft(path, "/")
	out := a.basePath() + "/assets/" + path
	if info, err := os.Stat(filepath.Join(a.cfg.AssetDir, filepath.FromSlash(path))); err == nil && !info.IsDir() {
		out += "?v=" + strconv.FormatInt(info.ModTime().Unix(), 10)
	}
	return out
}

func (a *App) themeAssetURL(s *reqState, theme, path string) string {
	path = strings.TrimLeft(path, "/")
	out := a.basePath() + "/themes/" + theme + "/assets/" + path
	if info, err := os.Stat(filepath.Join(a.cfg.ThemeDir, theme, "assets", filepath.FromSlash(path))); err == nil && !info.IsDir() {
		out += "?v=" + strconv.FormatInt(info.ModTime().Unix(), 10)
	}
	return out
}

func (a *App) uploadURL(path string) string {
	path = strings.TrimLeft(path, "/")
	if path == "" {
		return ""
	}
	return a.basePath() + "/" + path
}
