package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	stdhtml "html"
	"os"
	"path/filepath"
	"time"

	"myblog/internal/markdown"
	"myblog/internal/render"
	"myblog/internal/wasm"
)

// renderMarkdown 每次都绑定当前请求的外链主机策略与主题渲染器名称；
// 消毒器只接受内核生成的 extImgTag，禁止主题候选 HTML 绕过统一出口。
func (s *reqState) renderMarkdown(source string) string {
	title := func(key, fallback string) string {
		return s.themeT(key, nil, fallback)
	}
	md := markdown.NewDefault(title)
	san := render.NewSanitizer(render.WithExternalImages(func(src, alt string) string {
		return s.extImgTag(src, alt)
	}))
	registry, err := render.NewRegistry(render.SourceFunc(md.Render), san)
	if err != nil {
		s.app.logError("renderer registry initialization failed", err)
		return "<pre>" + stdhtml.EscapeString(source) + "</pre>"
	}
	registry.OnFallback = func(name string, cause error) {
		s.app.logError("theme renderer fallback: "+name, cause)
		s.audit("template", "renderer.fallback", "fail", map[string]any{"renderer": name, "reason": "renderer_failed"})
	}
	rendererName := ""
	renderCtx := map[string]any{"site_name": s.opt("site_name", "个人博客"), "language": "zh-CN", "post_id": s.renderPostID}
	if s.currentLocale != nil && s.activeTheme != "" {
		if pack, err := s.loadThemePack(s.activeTheme); err == nil {
			if s.currentLocale.Locale != "" {
				renderCtx["language"] = s.currentLocale.Locale
			}
			if pack.Meta.Renderer != "" && pack.Meta.Renderer != "default" {
				rendererName = pack.Meta.Renderer
			}
			if pack.Meta.ClientMode {
				// client_render 主题不得获得候选 HTML；模板读取转义后的原文自行在浏览器渲染。
				return `<pre class="raw-markdown">` + stdhtml.EscapeString(source) + `</pre>`
			}
			if rendererName != "" {
				path := filepath.Join(pack.Dir, "renderer.wasm")
				var raw []byte
				var readErr error
				if themeRoot, rootErr := os.OpenRoot(pack.Dir); rootErr == nil {
					raw, readErr = themeRoot.ReadFile("renderer.wasm")
					_ = themeRoot.Close()
				} else {
					readErr = rootErr
				}
				sum := sha256.Sum256(raw)
				digest := hex.EncodeToString(sum[:])
				sigState := s.app.inspectPackageSignature("theme", pack.Slug, pack.Dir, s.opt("require_signed_packages", "1") == "1")
				if readErr == nil && len(raw) > 0 && len(raw) <= wasm.MaxWasmBytes && s.opt("theme_renderer_approval_"+pack.Slug, "") == digest && acceptPackageSignature(sigState) {
					wr, werr := wasm.NewThemeRenderer(s.ctx, path, &wasmAppHost{app: s.app}, wasm.Options{Timeout: wasm.DefaultRenderTimeout})
					if werr != nil {
						s.app.logError("theme renderer load failed", werr)
						s.audit("template", "renderer.fallback", "fail", map[string]any{"renderer": rendererName, "reason": "renderer_load_failed"})
					} else {
						defer func() {
							closeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
							defer cancel()
							_ = wr.Close(closeCtx)
						}()
						_ = registry.Register(rendererName, render.RendererFunc(func(ctx context.Context, inputSource string) (string, error) {
							return wr.Render(ctx, inputSource, renderCtx)
						}))
					}
				} else {
					reason := "digest_or_manifest_not_confirmed"
					if !acceptPackageSignature(sigState) {
						reason = "signature_" + sigState.Reason
					}
					s.audit("template", "renderer.unconfirmed", "fail", map[string]any{"renderer": rendererName, "reason": reason})
				}
			}
		}
	}
	out, err := registry.RenderSafe(s.ctx, rendererName, source)
	if err != nil {
		s.app.logError("markdown render failed", err)
		return "<pre>" + stdhtml.EscapeString(source) + "</pre>"
	}
	return out
}

func (s *reqState) adminStatusLabel(status string) string {
	key := "admin.status." + status
	fallback := status
	switch status {
	case "published":
		fallback = "已发布"
	case "pending":
		fallback = "待审核"
	case "draft":
		fallback = "草稿"
	case "trash":
		fallback = "回收站"
	case "success":
		fallback = "成功"
	case "fail":
		fallback = "失败"
	case "admin":
		fallback = "管理员"
	case "editor":
		fallback = "编辑"
	case "user":
		fallback = "普通用户"
	case "guest":
		fallback = "游客"
	}
	label := s.adminT(key)
	if label == key {
		return fallback
	}
	return label
}

func (s *reqState) postContentHook(html string) string {
	if s.app.bus == nil || !s.app.bus.Has("post_content") {
		return html
	}
	result := s.app.applyFilterValue(s, "post_content", html)
	if out, ok := result.(string); ok {
		// L1 post_content 过滤器由内核模块产生；L2/L3 返回内容包装前经过纯文本转义。
		return out
	}
	return html
}
