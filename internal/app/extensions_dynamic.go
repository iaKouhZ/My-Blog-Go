package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"myblog/internal/hook"
	"myblog/internal/lua"
	"myblog/internal/render"
)

const maxDynamicExtensions = 16

// luaHost 是 L2 沙箱唯一宿主实现：slug 由运行时固定注入，所有读写按插件命名空间隔离。
type luaHost struct{ app *App }

func (h *luaHost) OptionGet(ctx context.Context, slug, key string) (string, bool, error) {
	if _, builtin := h.app.builtinModules[slug]; builtin || !pluginSlugPattern.MatchString(slug) {
		return "", false, errors.New("invalid plugin namespace")
	}
	row, err := h.app.db.Query("plugin_data").
		Where("plugin", "=", slug).Where("scope", "=", "global").Where("user_id", "=", 0).Where("data_key", "=", key).
		First(ctx, "data_value", "expires_at")
	if err != nil {
		return "", false, err
	}
	if row == nil {
		return "", false, nil
	}
	if row.Has("expires_at") {
		expires := row.Time("expires_at")
		if !expires.IsZero() && !expires.After(h.app.now()) {
			return "", false, nil
		}
	}
	return row.Str("data_value"), true, nil
}

func (h *luaHost) OptionSet(ctx context.Context, slug, key, value string) error {
	if _, builtin := h.app.builtinModules[slug]; builtin || !pluginSlugPattern.MatchString(slug) {
		return errors.New("invalid plugin namespace")
	}
	if len(key) < 1 || len(key) > 64 || len(value) > 4096 {
		return errors.New("plugin option exceeds limit")
	}
	return h.app.pluginDataSet(ctx, slug, "global", 0, key, value, 0)
}

func (h *luaHost) Log(ctx context.Context, entry lua.LogEntry) error {
	action := entry.Action
	if action == "" {
		action = "log"
	}
	if !strings.HasPrefix(action, entry.Slug+".") {
		action = entry.Slug + "." + action
	}
	result := entry.Result
	if result == "" {
		result = "success"
	}
	detail := map[string]any{"result": result, "detail": entry.Detail}
	if s := stateFromContext(ctx); s != nil {
		s.audit("plugin", action, result, detail)
		return nil
	}
	h.app.auditRaw(ctx, "0.0.0.0", "runtime", 0, "plugin", "plugin", action, result, detail)
	return nil
}

func (h *luaHost) T(ctx context.Context, slug, key string, args ...string) (string, error) {
	_ = ctx
	if !pluginSlugPattern.MatchString(slug) {
		return key, nil
	}
	locale := "zh_CN"
	if raw, err := h.app.GetOption(context.Background(), "admin_locale", "zh_CN"); err == nil && (raw == "en_US" || raw == "zh_CN") {
		locale = raw
	}
	// 以插件目录为受限根读取语言包，路径片段或符号链接都无法逃出该插件目录。
	root, err := os.OpenRoot(filepath.Join(h.app.cfg.PluginDir, slug))
	if err != nil {
		return key, nil
	}
	defer root.Close()
	load := func(code string) map[string]string {
		raw, err := root.ReadFile(filepath.Join("langs", code+".json"))
		if err != nil || len(raw) > 1<<20 {
			return map[string]string{}
		}
		out := map[string]string{}
		if json.Unmarshal(raw, &out) != nil {
			return map[string]string{}
		}
		return out
	}
	if text, ok := load(locale)[key]; ok {
		return msgFormat(text, stringArgs(args)...), nil
	}
	if text, ok := load("zh_CN")[key]; ok {
		return msgFormat(text, stringArgs(args)...), nil
	}
	return key, nil
}

// StorageGet/Set 是 L3 Wasm 宿主 storage_* 的同一 plugin_data 命名空间实现。
func (h *luaHost) StorageGet(ctx context.Context, slug, key string) (string, bool, error) {
	return h.OptionGet(ctx, slug, key)
}

func (h *luaHost) StorageSet(ctx context.Context, slug, key, value string) error {
	return h.OptionSet(ctx, slug, key, value)
}

// RenderData 只返回白名单只读字段，绝不暴露会话、口令或其它用户数据。
func (h *luaHost) RenderData(ctx context.Context, name string) (string, bool) {
	s := stateFromContext(ctx)
	if s == nil {
		return "", false
	}
	switch name {
	case "site_name":
		return s.opt("site_name", "个人博客"), true
	case "language", "locale":
		if s.currentLocale != nil && s.currentLocale.Locale != "" {
			return s.currentLocale.Locale, true
		}
		return s.opt("admin_locale", "zh_CN"), true
	case "path":
		return s.canonicalRequestPath(), true
	case "post_id":
		return fmtUint(s.renderPostID), true
	case "user_id":
		if u := s.currentUser(); u != nil {
			return fmtUint(u.ID), true
		}
		return "0", true
	default:
		return "", false
	}
}

func stringArgs(in []string) []any {
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = v
	}
	return out
}

func (a *App) loadDynamicExtensions(ctx context.Context) error {
	return a.loadAllDynamic(ctx)
}

func (a *App) loadAllDynamic(ctx context.Context) error {
	active := a.activePlugins(ctx)
	var firstErr error
	for _, slug := range active {
		if _, builtin := a.builtinModules[slug]; builtin {
			continue
		}
		if err := a.loadRuntimePlugin(ctx, slug); err != nil {
			a.logError("load dynamic plugin failed slug="+slug, err)
			a.auditRaw(ctx, "0.0.0.0", "runtime", 0, "plugin", "plugin", "plugin.runtime_load_failed", "fail", map[string]any{"slug": slug, "reason": "runtime_load_failed"})
			// 启动期运行失败自动禁用，避免处于“显示启用但未生效”的失效开放状态。
			next := removeString(active, slug)
			encoded, _ := json.Marshal(next)
			if err := a.SetOption(ctx, "active_plugins", string(encoded)); err != nil {
				a.logError("deactivate failed dynamic plugin", err)
			}
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	// 单个坏插件不应阻止站点启动，管理页会看到其已被禁用及失败审计。
	return nil
}

func (a *App) isWasmPackage(dir string) bool {
	if fileExists(filepath.Join(dir, "main.lua")) {
		return false
	}
	return fileExists(filepath.Join(dir, "plugin.wasm")) || fileExists(filepath.Join(dir, "main.wasm")) || fileExists(filepath.Join(dir, "renderer.wasm"))
}

type hookInvoker interface {
	Invoke(ctx context.Context, hook string, input any) (any, error)
}

type luaHookInvoker struct{ rt *lua.Runtime }

func (l luaHookInvoker) Invoke(ctx context.Context, hook string, input any) (any, error) {
	table, _ := input.(map[string]any)
	if table == nil {
		table = map[string]any{}
	}
	return l.rt.Invoke(ctx, hook, table)
}

// pluginManifestSlugMismatch 在加载运行时前确认 plugin.json 声明的 slug 与安装目录名一致。
// 清单解析失败交由专用加载器返回精确错误，这里只拦截已经解析出的身份错配。
func pluginManifestSlugMismatch(slug, dir string) bool {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false
	}
	defer root.Close()
	info, err := root.Lstat("plugin.json")
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 65536 {
		return false
	}
	raw, err := root.ReadFile("plugin.json")
	if err != nil {
		return false
	}
	var doc struct {
		Slug string `json:"slug"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return false
	}
	return doc.Slug != "" && doc.Slug != slug
}

func (a *App) loadRuntimePlugin(ctx context.Context, slug string) error {
	if !pluginSlugPattern.MatchString(slug) {
		return errors.New("invalid plugin slug")
	}
	dir := filepath.Join(a.cfg.PluginDir, slug)
	dirRoot, err := os.OpenRoot(dir)
	if err != nil {
		return errors.New("plugin directory not found")
	}
	if err := dirRoot.Close(); err != nil {
		return errors.New("plugin directory unavailable")
	}
	if pluginManifestSlugMismatch(slug, dir) {
		if a.db != nil {
			a.auditRaw(ctx, "0.0.0.0", "runtime", 0, "plugin", "plugin", "plugin.slug_mismatch", "fail", map[string]any{"slug": slug, "reason": "manifest_slug_mismatch"})
		}
		return errors.New("plugin manifest slug does not match directory slug")
	}
	a.extMu.Lock()
	defer a.extMu.Unlock()
	if _, exists := a.extRuntimes[slug]; exists {
		return nil
	}
	if len(a.extRuntimes) >= maxDynamicExtensions {
		return errors.New("active dynamic plugin limit reached")
	}
	if a.isWasmPackage(dir) {
		return a.loadWasmRuntimeLocked(ctx, slug, dir)
	}
	if !fileExists(filepath.Join(dir, "main.lua")) {
		return errors.New("plugin main.lua missing")
	}
	rt, err := lua.LoadPluginBound(ctx, dir, &luaHost{app: a}, lua.Options{Timeout: runtimeLuaTimeout})
	if err != nil {
		return err
	}
	if err := a.registerRuntimeHooksLocked(slug, luaHookInvoker{rt: rt}, rt.RegisteredHooks()); err != nil {
		rt.Close()
		return err
	}
	a.extRuntimes[slug] = rt.Close
	return nil
}

func (a *App) loadRuntimeExtension(s *reqState, slug string) error {
	return a.loadRuntimePlugin(s.ctx, slug)
}

func (a *App) unloadRuntimeExtension(slug string) {
	a.extMu.Lock()
	closeFn := a.extRuntimes[slug]
	delete(a.extRuntimes, slug)
	a.extMu.Unlock()
	if closeFn != nil {
		closeFn()
	}
}

func luaPolicy(hookName string) hook.Policy {
	switch hookName {
	case "comment_write_allowed", "comment_before_save", "comment_pre_save", "post_pre_save", "post_saved":
		return hook.FailClose
	default:
		return hook.FailOpen
	}
}

func (s *reqState) sanitizeDynamicHTML(fragment string) string {
	san := render.NewSanitizer(render.WithExternalImages(func(src, alt string) string { return s.extImgTag(src, alt) }))
	return san.Sanitize(fragment)
}

func (a *App) registerRuntimeHooksLocked(slug string, rt hookInvoker, registered []string) error {
	if a.bus == nil {
		return errors.New("hook bus unavailable")
	}
	for _, hookName := range registered {
		name := hookName
		policy := luaPolicy(name)
		hp := policy
		var cb hook.Callback
		switch name {
		case "front_head", "front_footer", "front_sidebar":
			cb = func(ctx context.Context, args ...any) (any, error) {
				s := stateFromContext(ctx)
				if s == nil {
					return nil, errors.New("request context missing")
				}
				out, err := rt.Invoke(ctx, name, map[string]any{"site_name": s.opt("site_name", "个人博客"), "path": s.canonicalRequestPath()})
				if err != nil {
					return nil, err
				}
				fragment := ""
				switch v := out.(type) {
				case nil:
				case string:
					fragment = v
				case map[string]any:
					if htmlOut, ok := v["html"].(string); ok {
						fragment = htmlOut
					}
				}
				if fragment != "" {
					appendHookOutput(ctx, slug, s.sanitizeDynamicHTML(fragment))
				}
				return nil, nil
			}
		case "post_content":
			cb = func(ctx context.Context, args ...any) (any, error) {
				s := stateFromContext(ctx)
				if s == nil || len(args) < 1 {
					return args[0], nil
				}
				current, _ := args[0].(string)
				out, err := rt.Invoke(ctx, name, map[string]any{"content": current})
				if err != nil {
					return current, err
				}
				result := current
				switch v := out.(type) {
				case nil:
				case string:
					result = v
				case map[string]any:
					if htmlOut, ok := v["html"].(string); ok {
						result = htmlOut
					}
				}
				return s.sanitizeDynamicHTML(result), nil
			}
		case "comment_area_state":
			cb = func(ctx context.Context, args ...any) (any, error) {
				current, _ := args[0].(map[string]any)
				post, _ := args[1].(*Post)
				table := map[string]any{"list": current["list"], "form": current["form"], "actions": current["actions"], "post_id": uint64(0)}
				if post != nil {
					table["post_id"] = post.ID
				}
				out, err := rt.Invoke(ctx, name, table)
				if err != nil {
					return current, err
				}
				if merged, ok := out.(map[string]any); ok {
					res := map[string]any{"list": current["list"], "form": current["form"], "actions": current["actions"]}
					for _, k := range []string{"list", "form", "actions"} {
						if b, ok := merged[k].(bool); ok {
							res[k] = b
						}
					}
					return res, nil
				}
				return current, nil
			}
		case "comment_write_allowed":
			cb = func(ctx context.Context, args ...any) (any, error) {
				allowed, _ := args[0].(bool)
				action, _ := args[1].(string)
				postID := argUint64(args[2])
				commentID := argUint64(args[3])
				out, err := rt.Invoke(ctx, name, map[string]any{"allowed": allowed, "action": action, "post_id": postID, "comment_id": commentID})
				if err != nil {
					return false, err
				}
				if b, ok := out.(bool); ok {
					return allowed && b, nil
				}
				if m, ok := out.(map[string]any); ok {
					if b, ok := m["allow"].(bool); ok {
						return allowed && b, nil
					}
				}
				return allowed, nil
			}
		case "comment_before_save", "comment_pre_save":
			cb = func(ctx context.Context, args ...any) (any, error) {
				data, _ := args[0].(map[string]any)
				if data == nil {
					return nil, errors.New("comment payload missing")
				}
				table := map[string]any{"post_id": argUint64(data["post_id"]), "user_id": argUint64(data["user_id"]), "parent_id": argUint64(data["parent_id"]), "content": stringValue(data["content"])}
				out, err := rt.Invoke(ctx, name, table)
				if err != nil {
					return nil, err
				}
				switch v := out.(type) {
				case nil:
					return data, nil
				case bool:
					if !v {
						return nil, errors.New("comment rejected by plugin")
					}
					return data, nil
				case map[string]any:
					if allow, exists := v["allow"]; exists {
						if b, ok := allow.(bool); ok && !b {
							return nil, errors.New("comment rejected by plugin")
						}
					}
					next := make(map[string]any, len(data))
					for k, val := range data {
						next[k] = val
					}
					if content, ok := v["content"].(string); ok {
						next["content"] = content
					}
					return next, nil
				}
				return data, nil
			}
		case "post_pre_save":
			cb = func(ctx context.Context, args ...any) (any, error) {
				data, _ := args[0].(map[string]any)
				if data == nil {
					return nil, errors.New("post payload missing")
				}
				table := map[string]any{}
				for _, k := range []string{"title", "excerpt", "cover", "status"} {
					table[k] = stringValue(data[k])
				}
				table["content"] = stringValue(data["content"])
				table["id"] = argUint64(args[1])
				table["is_new"] = len(args) > 2 && args[2] == true
				out, err := rt.Invoke(ctx, name, table)
				if err != nil {
					return nil, err
				}
				if v, ok := out.(bool); ok {
					if !v {
						return nil, errors.New("post rejected by plugin")
					}
					return data, nil
				}
				if v, ok := out.(map[string]any); ok {
					if allow, exists := v["allow"]; exists {
						if b, ok := allow.(bool); ok && !b {
							return nil, errors.New("post rejected by plugin")
						}
					}
					next := make(map[string]any, len(data))
					for k, val := range data {
						next[k] = val
					}
					for _, k := range []string{"title", "excerpt", "cover", "status", "content"} {
						if val, ok := v[k].(string); ok {
							next[k] = val
						}
					}
					return next, nil
				}
				return data, nil
			}
		case "post_saved":
			cb = func(ctx context.Context, args ...any) (any, error) {
				id := argUint64(args[0])
				data, _ := args[1].(map[string]any)
				isNew := len(args) > 2 && args[2] == true
				table := map[string]any{"id": id, "is_new": isNew, "title": "", "status": "", "is_page": false}
				if data != nil {
					table["title"] = stringValue(data["title"])
					table["status"] = stringValue(data["status"])
					table["is_page"] = boolIntValue(data["is_page"]) == 1
				}
				_, err := rt.Invoke(ctx, name, table)
				return nil, err
			}
		case "post_deleted":
			cb = func(ctx context.Context, args ...any) (any, error) {
				_, err := rt.Invoke(ctx, name, map[string]any{"id": argUint64(args[0])})
				return nil, err
			}
		default:
			continue
		}
		if err := a.bus.OnOwned(slug, name, 10, hp, cb); err != nil {
			a.logError("register Lua hook failed event="+name, err)
			return nil
		}
	}
	return nil
}
