package app

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"strings"

	"myblog/internal/hook"
)

type reqStateContextKey struct{}

func stateFromContext(ctx context.Context) *reqState {
	if ctx == nil {
		return nil
	}
	if s, ok := ctx.Value(reqStateContextKey{}).(*reqState); ok {
		return s
	}
	return nil
}

func (s *reqState) busContext() context.Context {
	return context.WithValue(s.ctx, reqStateContextKey{}, s)
}

func appendHookOutput(ctx context.Context, owner, htmlOut string) {
	if htmlOut == "" {
		return
	}
	s := stateFromContext(ctx)
	if s == nil {
		return
	}
	// Bus 的展示型回调可并发触发；每个请求独立收集，不污染其它请求。
	_ = owner
	s.hookMu.Lock()
	defer s.hookMu.Unlock()
	if s.hookOutputs == nil {
		s.hookOutputs = map[string]*strings.Builder{}
	}
	// 当前正在收集的事件在 context 中不携带名称，因此只允许一个事件同时收集。
	for _, b := range s.hookOutputs {
		b.WriteString(htmlOut)
		break
	}
}

// activePlugins 读取并自愈启用清单：目录与内置模块都已不存在的 slug 自动移除并写审计。
func (a *App) activePlugins(ctx context.Context) []string {
	raw, err := a.GetOption(ctx, "active_plugins", "[]")
	if err != nil {
		a.logError("read active plugins failed", err)
		return nil
	}
	var list []string
	if json.Unmarshal([]byte(raw), &list) != nil {
		list = nil
	}
	valid := make([]string, 0, len(list))
	seen := map[string]bool{}
	dropped := []string{}
	for _, slug := range list {
		if seen[slug] {
			continue
		}
		seen[slug] = true
		if extIDPattern.MatchString(slug) && a.pluginExists(slug) {
			valid = append(valid, slug)
		} else {
			dropped = append(dropped, slug)
		}
	}
	if len(dropped) > 0 {
		if err := a.SetOption(ctx, "active_plugins", jsonString(valid)); err == nil {
			a.auditRaw(ctx, "0.0.0.0", "", 0, "guest", "plugin", "plugin.orphan_deactivate", "success", map[string]any{"slugs": strings.Join(dropped, ",")})
		}
	}
	return valid
}

func (a *App) attachHook(owner, event string, priority int, policy hook.Policy, fn hook.Callback) {
	if a.bus == nil {
		return
	}
	if err := a.bus.OnOwned(owner, event, priority, policy, fn); err != nil {
		a.logError("register hook failed event="+event+" owner="+owner, err)
	}
}

// registerModuleHooks 只注册已启用模块的 L1 能力；禁用时撤销全部归属回调。
func (a *App) registerModuleHooks(slug string) {
	if a.bus == nil {
		return
	}
	if _, ok := a.builtinModules[slug]; !ok {
		// 动态扩展的钩子由其运行时加载器注册与撤销；这里不能误删刚注册的回调。
		return
	}
	a.bus.RemoveOwner(slug)
	switch slug {
	case "qq-login":
		a.registerQQHooks(slug)
	}
}

func argUint64(v any) uint64 {
	switch x := v.(type) {
	case uint64:
		return x
	case int:
		if x < 0 {
			return 0
		}
		return uint64(x)
	case int64:
		if x < 0 {
			return 0
		}
		return uint64(x)
	case uint:
		return uint64(x)
	default:
		return 0
	}
}

// networkDisplayEvents 允许声明并获授权 http_fetch 的 Wasm 插件在展示钩子中使用有界网络预算，
// 其余钩子与非网络插件仍走 500ms 总线默认期限与 50/200ms Wasm 调用上限。
var networkDisplayEvents = map[string]bool{
	"front_head": true, "front_footer": true, "front_sidebar": true,
	"post_content": true, "comment_area_state": true,
}

func (s *reqState) ownerHasNetworkGrant(owner string) bool {
	if s == nil || s.app == nil || owner == "" {
		return false
	}
	if _, builtin := s.app.builtinModules[owner]; builtin {
		return false
	}
	if !s.isPluginActive(owner) {
		return false
	}
	info := s.wasmInfo(owner)
	return info.Valid && info.Approved && len(info.Selected.HTTPFetch) > 0
}

// actionDispatchContext 为包含网络能力展示钩子的分发提供匹配 runtimeWasmNetworkTimeout 的父期限；
// 总线尊重调用方 deadline，不再以默认 500ms 截断真实公网请求。
func (a *App) actionDispatchContext(s *reqState, event, owner string, filtered bool) (context.Context, context.CancelFunc) {
	ctx := s.busContext()
	if a.bus == nil || !networkDisplayEvents[event] {
		return ctx, nil
	}
	hasNetwork := false
	if filtered {
		hasNetwork = s.ownerHasNetworkGrant(owner)
	} else {
		for _, entry := range a.bus.Entries(event) {
			if s.ownerHasNetworkGrant(entry.Owner) {
				hasNetwork = true
				break
			}
		}
	}
	if !hasNetwork {
		return ctx, nil
	}
	return context.WithTimeout(ctx, runtimeWasmNetworkTimeout)
}

// doAction 触发展示/通知型动作，模板以受控 HTML 输出 L1 返回值。
func (a *App) doAction(s *reqState, event string, args ...any) {
	_ = a.actionHTML(s, event, args...)
}

func (a *App) actionHTML(s *reqState, event string, args ...any) string {
	return a.dispatchActionHTML(s, event, "", false, args...)
}

// actionHTMLOwned 仅收集指定归属（如 /bangumi 兼容路由的 bangumi-wall）的动作输出。
func (a *App) actionHTMLOwned(s *reqState, owner, event string, args ...any) string {
	return a.dispatchActionHTML(s, event, owner, true, args...)
}

func (a *App) dispatchActionHTML(s *reqState, event, owner string, filtered bool, args ...any) string {
	if s == nil {
		return ""
	}
	b := &strings.Builder{}
	if a.bus != nil {
		// 动作输出收集按事件隔离，模板串行渲染不会交叉污染。
		s.hookMu.Lock()
		if s.hookOutputs == nil {
			s.hookOutputs = map[string]*strings.Builder{}
		}
		prev, hadPrev := s.hookOutputs[event]
		s.hookOutputs[event] = b
		s.hookMu.Unlock()
		defer func() {
			s.hookMu.Lock()
			if hadPrev {
				s.hookOutputs[event] = prev
			} else {
				delete(s.hookOutputs, event)
			}
			s.hookMu.Unlock()
		}()
		ctx, cancel := a.actionDispatchContext(s, event, owner, filtered)
		if cancel != nil {
			defer cancel()
		}
		var errs []error
		if filtered {
			errs = a.bus.DoOwned(ctx, owner, event, args...)
		} else {
			errs = a.bus.Do(ctx, event, args...)
		}
		for _, err := range errs {
			var ce *hook.CallbackError
			if errors.As(err, &ce) {
				if s.app.db != nil {
					s.audit("security", "hook.failed:"+event, "fail", map[string]any{"owner": ce.Owner, "policy": ce.Policy.String(), "reason": "callback_failed", "timeout": ce.Timeout})
				}
			}
		}
	}
	if !filtered {
		// 内核级资源注入不依赖是否存在插件回调，也不进入模板上下文；
		// 仅对前台 front_head/front_footer 各注入一次，标签统一 HTML 转义且不放松 CSP。
		switch event {
		case "front_head":
			appendPluginAssetTags(s.activePluginAssets().CSS, true, b)
		case "front_footer":
			appendPluginAssetTags(s.activePluginAssets().JS, false, b)
		}
	}
	return b.String()
}

func appendPluginAssetTags(assets []pluginAsset, css bool, b *strings.Builder) {
	for _, asset := range assets {
		href := html.EscapeString(asset.URL)
		if css {
			b.WriteString(`<link rel="stylesheet" href="` + href + `">`)
		} else {
			b.WriteString(`<script src="` + href + `" defer></script>`)
		}
	}
}

func isFailCloseEvent(event string) bool {
	switch event {
	case "comment_write_allowed", "comment_before_save", "comment_pre_save", "post_pre_save":
		return true
	}
	return false
}

// applyFilterValue 统一走钩子总线；拦截型过滤器一旦失败返回 nil 让调用方 fail-close。
func (a *App) applyFilterValue(s *reqState, event string, value any, args ...any) any {
	if a.bus == nil || s == nil {
		return value
	}
	ctx, cancel := a.actionDispatchContext(s, event, "", false)
	if cancel != nil {
		defer cancel()
	}
	result, err := a.bus.Apply(ctx, event, value, args...)
	if err != nil {
		if ce := (*hook.CallbackError)(nil); errors.As(err, &ce) {
			if s.app.db != nil {
				s.audit("security", "hook.failed:"+event, "fail", map[string]any{"owner": ce.Owner, "policy": ce.Policy.String(), "reason": "callback_failed", "timeout": ce.Timeout})
			}
		}
		if isFailCloseEvent(event) {
			return nil
		}
		return value
	}
	return result
}

func (a *App) applyFrontPosts(posts []*Post, route string) []*Post {
	if a.bus == nil || !a.bus.Has("front_posts") {
		return posts
	}
	// 展示型过滤器失败时保留原页；总线会自动跳过 fail-open 回调并记录错误。
	result, err := a.bus.Apply(context.Background(), "front_posts", posts, route)
	if err != nil {
		return posts
	}
	if filtered, ok := result.([]*Post); ok {
		return filtered
	}
	return posts
}

// startRuntimePlugin/stopRuntimePlugin 在启用、禁用动态扩展时管理其运行时；L1 模块始终返回成功。
func (a *App) startRuntimePlugin(s *reqState, slug string) error {
	if _, builtin := a.builtinModules[slug]; builtin {
		return nil
	}
	return a.loadRuntimeExtension(s, slug)
}

func (a *App) stopRuntimePlugin(slug string) {
	a.unloadRuntimeExtension(slug)
}
