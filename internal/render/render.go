// Package render 提供渲染器注册表与富文本输出的唯一强制消毒出口。
// 渲染器（默认 goldmark 或主题 Wasm 扩展）只负责产出候选 HTML；无论输出是什么，
// 注册表都会把最终结果交给 Sanitizer 过滤，不存在绕过消毒的直出 API。
package render

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"sync"
)

// Renderer 是候选 HTML 渲染器接口。实现方只需返回候选片段，不得假定其已可安全输出；
// 错误表示本次渲染失败，注册表将按展示型 fail-open 策略回退到默认渲染器并通知 OnFallback。
type Renderer interface {
	Render(ctx context.Context, source string) (string, error)
}

// RendererFunc 把普通函数适配为 Renderer，便于注册函数式渲染器或测试替身。
type RendererFunc func(ctx context.Context, source string) (string, error)

// Render 实现 Renderer；ctx 原样传入被调函数，nil 函数视为错误而不 panic。
func (f RendererFunc) Render(ctx context.Context, source string) (string, error) {
	if f == nil {
		return "", errors.New("render: nil renderer function")
	}
	return f(ctx, source)
}

// SourceFunc 适配没有 context/error 的同步渲染函数，例如 (*markdown.Renderer).Render 的方法值。
type SourceFunc func(source string) string

// Render 实现 Renderer；ctx 已取消时立即返回错误，不继续消耗渲染资源。
func (f SourceFunc) Render(ctx context.Context, source string) (string, error) {
	if f == nil {
		return "", errors.New("render: nil source function")
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	return f(source), nil
}

var rendererNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// Registry 保存默认渲染器与按主题名注册的渲染器，并强制所有输出经同一个 Sanitizer。
// Registry 可在并发请求间复用；渲染器实现自身的并发安全由注册方保证。
type Registry struct {
	mu              sync.RWMutex
	sanitizer       *Sanitizer
	defaultRenderer Renderer
	named           map[string]Renderer

	// OnFallback 可选：命名渲染器未注册、返回错误或 panic，回退默认渲染器时被调用，供应用写审计日志。
	// err 描述缺失/失败原因，name 为请求的主题渲染器名。回调应快速返回，不要同步调用 Registry 的写方法；
	// 回调自身 panic 会被隔离，不影响本次渲染。建议在开始并发渲染前设置。
	OnFallback func(name string, err error)
}

// NewRegistry 创建注册表；def 必填，为 nil 时返回错误而非延迟 panic。
// san 为 nil 时使用不开放外链图片的默认消毒器，仍会执行 bluemonday 白名单与降级，绝不跳过消毒。
func NewRegistry(def Renderer, san *Sanitizer) (*Registry, error) {
	if def == nil {
		return nil, errors.New("render: default renderer is required")
	}
	if san == nil {
		san = NewSanitizer()
	}
	return &Registry{
		sanitizer:       san,
		defaultRenderer: def,
		named:           make(map[string]Renderer),
	}, nil
}

// Register 注册或替换命名渲染器。名称用于主题/调试定位，必须是 1–64 位字母数字开头、仅含字母数字与 _ . - 的标识。
// 同名替换是主题升级/重新加载的常规路径；r 为 nil 时返回错误。
func (r *Registry) Register(name string, renderer Renderer) error {
	if r == nil {
		return errors.New("render: nil registry")
	}
	if !rendererNameRE.MatchString(name) {
		return fmt.Errorf("render: invalid renderer name %q", name)
	}
	if renderer == nil {
		return fmt.Errorf("render: renderer %q is nil", name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.named == nil {
		r.named = make(map[string]Renderer)
	}
	r.named[name] = renderer
	return nil
}

// SetDefault 替换默认渲染器；默认渲染器是主题渲染器不可用时的兜底路径，不能为 nil。
func (r *Registry) SetDefault(renderer Renderer) error {
	if r == nil {
		return errors.New("render: nil registry")
	}
	if renderer == nil {
		return errors.New("render: default renderer is nil")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.defaultRenderer = renderer
	return nil
}

// Unregister 移除命名渲染器；返回是否确有该注册项。移除后使用该名称渲染会安全回退到默认渲染器。
func (r *Registry) Unregister(name string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.named[name]; !ok {
		return false
	}
	delete(r.named, name)
	return true
}

// Names 返回已注册的命名渲染器名称（已排序副本），便于管理后台展示与诊断。
func (r *Registry) Names() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	names := make([]string, 0, len(r.named))
	for name := range r.named {
		names = append(names, name)
	}
	r.mu.RUnlock()
	sort.Strings(names)
	return names
}

// Render 使用默认渲染器渲染并进行强制消毒；结果可直接交给模板以可信富文本输出。
// 渲染器报错或 panic 时返回错误（命名渲染器的回退见 RenderSafe），不返回未消毒的候选内容。
func (r *Registry) Render(ctx context.Context, source string) (string, error) {
	return r.renderResolved(ctx, "", source)
}

// RenderSafe 使用指定名称的渲染器渲染；名称未注册、渲染器报错或 panic 时回退默认渲染器并触发 OnFallback。
// 无论命中哪个渲染器，返回值都已经过 Sanitizer 统一消毒，调用方无需也不能再做“已消毒”判断。
// name 为空等价于 Render。默认渲染器自身失败时返回错误，不输出任何未经消毒或半成品 HTML。
func (r *Registry) RenderSafe(ctx context.Context, name, source string) (string, error) {
	return r.renderResolved(ctx, name, source)
}

func (r *Registry) renderResolved(ctx context.Context, name, source string) (string, error) {
	if r == nil {
		return "", errors.New("render: nil registry")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	r.mu.RLock()
	san := r.sanitizer
	def := r.defaultRenderer
	var chosen Renderer
	registered := false
	if name != "" {
		chosen, registered = r.named[name]
	}
	onFallback := r.OnFallback
	r.mu.RUnlock()

	if san == nil {
		san = defaultSanitizer
	}
	if name == "" {
		if def == nil {
			return "", errors.New("render: no default renderer configured")
		}
		out, err := invokeRenderer(ctx, def, source)
		if err != nil {
			return "", fmt.Errorf("render: default renderer: %w", err)
		}
		return san.Sanitize(out), nil
	}

	var namedErr error
	if !registered || chosen == nil {
		namedErr = fmt.Errorf("render: renderer %q is not registered", name)
	} else {
		out, err := invokeRenderer(ctx, chosen, source)
		if err == nil {
			return san.Sanitize(out), nil
		}
		namedErr = err
	}
	// 请求已取消/超时属于控制流，不再为了回退默认渲染器继续消耗资源。
	if err := ctx.Err(); err != nil {
		return "", err
	}
	notifyFallback(onFallback, name, namedErr)
	if def == nil {
		return "", fmt.Errorf("render: no default renderer configured for fallback after %q: %w", name, namedErr)
	}
	out, err := invokeRenderer(ctx, def, source)
	if err != nil {
		return "", fmt.Errorf("render: fallback to default renderer failed: %w", err)
	}
	return san.Sanitize(out), nil
}

// invokeRenderer 执行渲染器并把 panic 转为错误，避免恶意/缺陷主题渲染扩展拖垮请求进程。
func invokeRenderer(ctx context.Context, renderer Renderer, source string) (out string, err error) {
	if renderer == nil {
		return "", errors.New("render: renderer is nil")
	}
	defer func() {
		if rec := recover(); rec != nil {
			out = ""
			err = fmt.Errorf("render: renderer panic: %v", rec)
		}
	}()
	return renderer.Render(ctx, source)
}

// notifyFallback 触发回退审计回调；回调 panic 被隔离，确保展示型失败仍然 fail-open。
func notifyFallback(fn func(name string, err error), name string, err error) {
	if fn == nil {
		return
	}
	defer func() {
		if rec := recover(); rec != nil {
			return
		}
	}()
	fn(name, err)
}
