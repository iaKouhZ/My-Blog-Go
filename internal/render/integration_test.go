package render_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"myblog/internal/markdown"
	"myblog/internal/render"
)

func TestMarkdownCandidateThroughRegistryAndSanitizer(t *testing.T) {
	md := markdown.NewDefault(nil)
	var extCalls []string
	san := render.NewSanitizer(render.WithExternalImages(func(src, alt string) string {
		extCalls = append(extCalls, src+"|"+alt)
		if src == "https://trusted.example/ok.png" {
			return `<img src="https://trusted.example/ok.png" alt="trusted" referrerpolicy="no-referrer" loading="lazy" decoding="async">`
		}
		return ""
	}))
	fallbackEvents := 0
	reg, err := render.NewRegistry(render.SourceFunc(md.Render), san)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	reg.OnFallback = func(name string, err error) { fallbackEvents++ }

	src := "> [!tip] 标题 **粗体**\n" +
		"> | a | b |\n> |---|---|\n> | $|x|$ | `c|d` |\n>\n> $$a<b$$\n\n" +
		"![local](/uploads/a.png)\n" +
		"![trusted](https://trusted.example/ok.png)\n" +
		"![denied](https://evil.example/x.png)\n" +
		"[bad](javascript:alert(1))\n" +
		"<script>alert(1)</script>"

	out, err := reg.Render(context.Background(), src)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	for _, want := range []string{
		`<div class="callout callout-tip"><div class="callout-title">标题 <strong>粗体</strong></div>`,
		`<div class="callout-content">`,
		`<div class="table-wrap"><table><thead><tr><th>a</th><th>b</th></tr></thead><tbody><tr><td><span class="tex-inline">|x|</span></td><td><code>c|d</code></td></tr></tbody></table></div>`,
		`<div class="tex-block">a&lt;b</div>`,
		`<img src="/uploads/a.png" alt="local">`,
		`<img src="https://trusted.example/ok.png" alt="trusted" referrerpolicy="no-referrer" loading="lazy" decoding="async">`,
		`denied`,
		`bad`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("sanitized markdown output missing %q\n got: %q", want, out)
		}
	}
	for _, bad := range []string{"<script", "javascript:", "href=\"javascript", "onerror", "onclick", "https://evil.example", "<iframe", "raw HTML omitted"} {
		if strings.Contains(out, bad) {
			t.Fatalf("sanitized markdown output unexpectedly contains %q\n got: %q", bad, out)
		}
	}
	wantCalls := []string{"https://trusted.example/ok.png|trusted", "https://evil.example/x.png|denied"}
	if !reflect.DeepEqual(extCalls, wantCalls) {
		t.Fatalf("external image callbacks = %#v, want %#v", extCalls, wantCalls)
	}
	if fallbackEvents != 0 {
		t.Fatalf("default render must not trigger fallback, events=%d", fallbackEvents)
	}

	// 恶意/缺陷主题渲染器：成功返回的恶意候选仍被统一消毒。
	if err := reg.Register("wasm-evil", render.RendererFunc(func(ctx context.Context, source string) (string, error) {
		return `<p onclick="x">named</p><script>alert(1)</script><img src="https://evil.example/a.png" alt="ev">`, nil
	})); err != nil {
		t.Fatalf("Register: %v", err)
	}
	out, err = reg.RenderSafe(context.Background(), "wasm-evil", src)
	if err != nil {
		t.Fatalf("RenderSafe(wasm-evil): %v", err)
	}
	if out != `<p>named</p>ev` {
		t.Fatalf("malicious named renderer output = %q, want sanitized <p>named</p>ev", out)
	}

	// 渲染器报错：回退默认 goldmark 渲染器，结果仍完整消毒并写回退通知。
	if err := reg.Register("wasm-broken", render.RendererFunc(func(ctx context.Context, source string) (string, error) {
		return `<script>failed-theme</script>`, errors.New("wasm trap")
	})); err != nil {
		t.Fatalf("Register: %v", err)
	}
	out, err = reg.RenderSafe(context.Background(), "wasm-broken", src)
	if err != nil {
		t.Fatalf("RenderSafe(wasm-broken): %v", err)
	}
	if fallbackEvents != 1 {
		t.Fatalf("fallback events = %d, want 1", fallbackEvents)
	}
	for _, want := range []string{`<div class="callout callout-tip">`, `<img src="/uploads/a.png" alt="local">`, `<div class="tex-block">a&lt;b</div>`} {
		if !strings.Contains(out, want) {
			t.Fatalf("fallback output missing %q\n got: %q", want, out)
		}
	}
	for _, bad := range []string{"<script", "failed-theme", "javascript:", "https://evil.example"} {
		if strings.Contains(out, bad) {
			t.Fatalf("fallback output contains %q\n got: %q", bad, out)
		}
	}
}
