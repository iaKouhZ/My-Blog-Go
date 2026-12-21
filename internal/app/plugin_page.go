package app

import (
	"html/template"
	"net/http"
	"strings"
)

type pluginPageRoute struct {
	Slug          string
	FallbackTitle string
}

// pluginPageCompatRoutes 是 PHP 自定义整页路由在 Go 内核中的兼容映射；
// 已签名插件包不可修改，因此由内核按插件归属触发展示钩子并渲染 plugin_page 视图。
var pluginPageCompatRoutes = map[string]pluginPageRoute{
	"bangumi": {Slug: "bangumi-wall", FallbackTitle: "追番封面墙"},
}

func (a *App) handlePluginPageRoute(s *reqState, route string) {
	target, ok := pluginPageCompatRoutes[route]
	if !ok {
		a.handleNotFound(s)
		return
	}
	if !s.isPluginActive(target.Slug) {
		a.handleNotFound(s)
		return
	}
	if s.r.Method != http.MethodGet && s.r.Method != http.MethodHead {
		s.w.Header().Set("Allow", "GET, HEAD")
		http.Error(s.w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	a.renderPluginPage(s, target.Slug, target.FallbackTitle)
}

func (s *reqState) pluginPageTitle(slug, fallback string) string {
	if s.app != nil && s.app.db != nil {
		if v, err := s.app.pluginDataGet(s.ctx, slug, "global", 0, "title"); err == nil {
			if title := strings.TrimSpace(v); title != "" {
				return truncateRunes(title, 100)
			}
		}
	}
	if s.app != nil {
		if m, _, err := s.app.readWasmManifest(slug); err == nil {
			if title := strings.TrimSpace(m.DefaultOptions["title"]); title != "" {
				return truncateRunes(title, 100)
			}
			if title := strings.TrimSpace(m.Name); title != "" {
				return truncateRunes(title, 100)
			}
		}
	}
	return fallback
}

func (a *App) renderPluginPage(s *reqState, slug, fallbackTitle string) {
	s.ensureFrontLocale()
	title := s.pluginPageTitle(slug, fallbackTitle)
	// 仅触发该插件归属的展示钩子，避免其它插件的 front_sidebar 输出混入插件整页。
	raw := a.actionHTMLOwned(s, slug, "front_sidebar")
	htmlOut := ""
	if strings.TrimSpace(raw) != "" {
		// 输出统一走内核消毒器与外链图片策略，模板只接收受控 template.HTML。
		htmlOut = s.sanitizeDynamicHTML(raw)
	}
	s.w.Header().Set("Content-Security-Policy", s.cspHeader())
	ctx := s.baseContext("plugin_page", title)
	ctx["pluginSlug"] = slug
	ctx["pluginTitle"] = title
	ctx["pluginHtml"] = template.HTML(htmlOut) // #nosec G203 -- htmlOut 已通过 sanitizeDynamicHTML 统一消毒出口（白名单+外链图片策略）
	s.renderPage("plugin_page", ctx)
}
