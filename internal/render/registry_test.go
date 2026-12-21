package render

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func okRenderer(out string) Renderer {
	return RendererFunc(func(ctx context.Context, source string) (string, error) {
		return out, nil
	})
}

func mustNewRegistry(t *testing.T, def Renderer, san *Sanitizer) *Registry {
	t.Helper()
	reg, err := NewRegistry(def, san)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return reg
}

func TestRegistryConstructionAndManagement(t *testing.T) {
	if reg, err := NewRegistry(nil, nil); err == nil || reg != nil {
		t.Fatalf("NewRegistry(nil, nil) = (%v, %v), want (nil, error)", reg, err)
	}

	// san 为 nil 时使用默认安全消毒器，仍会过滤脚本/事件属性，而不是跳过消毒。
	reg := mustNewRegistry(t, okRenderer(`<script>alert(1)</script><p onclick="x">ok</p>`), nil)
	out, err := reg.Render(context.Background(), "src")
	if err != nil || out != "<p>ok</p>" {
		t.Fatalf("Render with nil sanitizer = (%q, %v), want (<p>ok</p>, nil)", out, err)
	}

	invalidNames := []string{"", " has-space", "has space", "a/b", "a\"b", "a<b", "-dash", ".dot", "中文", strings.Repeat("a", 65)}
	for _, name := range invalidNames {
		if err := reg.Register(name, okRenderer("<p>x</p>")); err == nil {
			t.Errorf("Register(%q) unexpectedly succeeded", name)
		}
	}
	validNames := []string{"a", "Theme_1", "theme.v1-x_y", strings.Repeat("a", 64)}
	for _, name := range validNames {
		if err := reg.Register(name, okRenderer("<p>"+name+"</p>")); err != nil {
			t.Errorf("Register(%q): %v", name, err)
		}
	}
	if err := reg.Register("nil", nil); err == nil {
		t.Error("Register with nil renderer unexpectedly succeeded")
	}

	wantNames := append([]string(nil), validNames...)
	// 简单选择排序，避免测试为了排序单独引入依赖。
	for i := 1; i < len(wantNames); i++ {
		for j := i; j > 0 && wantNames[j] < wantNames[j-1]; j-- {
			wantNames[j], wantNames[j-1] = wantNames[j-1], wantNames[j]
		}
	}
	gotNames := reg.Names()
	if len(gotNames) != len(wantNames) {
		t.Fatalf("Names() = %v, want %v", gotNames, wantNames)
	}
	for i := range wantNames {
		if gotNames[i] != wantNames[i] {
			t.Fatalf("Names() = %v, want %v", gotNames, wantNames)
		}
	}

	// 同名注册是替换语义。
	if err := reg.Register("dup", okRenderer("<p>first</p>")); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("dup", okRenderer("<p>second</p>")); err != nil {
		t.Fatal(err)
	}
	out, err = reg.RenderSafe(context.Background(), "dup", "src")
	if err != nil || out != "<p>second</p>" {
		t.Fatalf("replaced named renderer = (%q, %v)", out, err)
	}

	if err := reg.SetDefault(nil); err == nil {
		t.Error("SetDefault(nil) unexpectedly succeeded")
	}
	if err := reg.SetDefault(okRenderer(`<p>new default</p><script>bad()</script>`)); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}
	out, err = reg.Render(context.Background(), "src")
	if err != nil || out != "<p>new default</p>" {
		t.Fatalf("Render after SetDefault = (%q, %v)", out, err)
	}
	if !reg.Unregister("dup") {
		t.Error("Unregister(dup) = false, want true")
	}
	if reg.Unregister("dup") {
		t.Error("second Unregister(dup) = true, want false")
	}
	if reg.Unregister("never-registered") {
		t.Error("Unregister(missing) = true, want false")
	}

	// 零值与 nil 接收者不 panic。
	var zero Registry
	if out, err := zero.Render(context.Background(), "src"); err == nil || out != "" {
		t.Fatalf("zero Registry.Render = (%q, %v), want error and empty", out, err)
	}
	if err := zero.Register("x", okRenderer("<p>x</p>")); err != nil {
		t.Fatalf("zero Registry.Register: %v", err)
	}
	if out, err := zero.RenderSafe(context.Background(), "x", "src"); err != nil || out != "<p>x</p>" {
		t.Fatalf("zero Registry.RenderSafe with registered name = (%q, %v), want sanitized <p>x</p>", out, err)
	}
	if out, err := zero.Render(context.Background(), "src"); err == nil || out != "" {
		t.Fatalf("zero Registry.Render without default = (%q, %v), want error", out, err)
	}
	if zero.Unregister("x") != true || zero.Unregister("x") != false {
		t.Error("zero Registry.Unregister accounting wrong")
	}

	var nilReg *Registry
	if _, err := nilReg.Render(context.Background(), "src"); err == nil {
		t.Error("nil Registry.Render returned nil error")
	}
	if _, err := nilReg.RenderSafe(context.Background(), "x", "src"); err == nil {
		t.Error("nil Registry.RenderSafe returned nil error")
	}
	if err := nilReg.Register("x", okRenderer("x")); err == nil {
		t.Error("nil Registry.Register returned nil error")
	}
	if err := nilReg.SetDefault(okRenderer("x")); err == nil {
		t.Error("nil Registry.SetDefault returned nil error")
	}
	if nilReg.Unregister("x") {
		t.Error("nil Registry.Unregister returned true")
	}
	if names := nilReg.Names(); names != nil {
		t.Errorf("nil Registry.Names = %v, want nil", names)
	}
}

func TestRegistryAlwaysSanitizesDefaultAndNamedOutput(t *testing.T) {
	var defaultSource string
	def := RendererFunc(func(ctx context.Context, source string) (string, error) {
		defaultSource = source
		return `<div onclick="x">ok</div><script>alert(1)</script><a href="javascript:alert(1)">bad</a>` +
			`<img src="https://evil.example/a.png" alt="外链图"><img src="/local.png" alt="本地" onerror="x"><iframe src=x>frame</iframe>`, nil
	})
	reg := mustNewRegistry(t, def, nil)
	out, err := reg.Render(context.Background(), "the-source")
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	assertEqual(t, out, `<div>ok</div><a>bad</a>外链图<img src="/local.png" alt="本地">`)
	assertNotContains(t, out, "<script", "onclick", "onerror", "javascript:", "<iframe", "https://evil.example")
	assertEqual(t, defaultSource, "the-source")

	// 命名渲染器返回恶意候选时也必须经过同一消毒出口，即使默认渲染器完全正常。
	evil := okRenderer(`<p onclick="x">evil</p><img src="javascript:alert(1)" alt="evil-alt"><iframe src=x></iframe><a href="javascript:x">link</a>`)
	if err := reg.Register("evil", evil); err != nil {
		t.Fatal(err)
	}
	out, err = reg.RenderSafe(context.Background(), "evil", "src")
	if err != nil {
		t.Fatalf("RenderSafe(evil): %v", err)
	}
	assertEqual(t, out, `<p>evil</p>evil-alt<a>link</a>`)
	assertNotContains(t, out, "<script", "onclick", "javascript:", "<iframe")

	if err := reg.Register("good", okRenderer("<p>named</p>")); err != nil {
		t.Fatal(err)
	}
	out, err = reg.RenderSafe(context.Background(), "good", "src")
	if err != nil || out != "<p>named</p>" {
		t.Fatalf("RenderSafe(good) = (%q, %v)", out, err)
	}
	// RenderSafe 空名称等价于默认渲染，仍被消毒。
	out, err = reg.RenderSafe(context.Background(), "", "the-source")
	if err != nil || !strings.HasPrefix(out, "<div>ok</div>") || strings.Contains(out, "<script") {
		t.Fatalf("RenderSafe(empty) = (%q, %v)", out, err)
	}
}

func TestRegistryFallbackToDefaultOnNamedFailure(t *testing.T) {
	type event struct {
		name string
		err  error
	}
	var events []event
	def := okRenderer(`<p>fallback</p><script>alert("default")</script>`)
	reg := mustNewRegistry(t, def, nil)
	reg.OnFallback = func(name string, err error) {
		events = append(events, event{name, err})
	}

	if err := reg.Register("broken-error", RendererFunc(func(ctx context.Context, source string) (string, error) {
		return `<script>should-not-leak</script>`, errors.New("theme exploded")
	})); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("broken-panic", RendererFunc(func(ctx context.Context, source string) (string, error) {
		panic("kaboom")
	})); err != nil {
		t.Fatal(err)
	}
	var nilFunc RendererFunc
	if err := reg.Register("broken-nil-func", nilFunc); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("evil-success", okRenderer(`<p>evil</p><script>alert(1)</script>`)); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name        string
		wantContain string
		wantOut     string
	}{
		{"ghost", "not registered", "<p>fallback</p>"},
		{"broken-error", "theme exploded", "<p>fallback</p>"},
		{"broken-panic", "panic", "<p>fallback</p>"},
		{"broken-nil-func", "nil renderer function", "<p>fallback</p>"},
	}
	for _, tc := range cases {
		out, err := reg.RenderSafe(context.Background(), tc.name, "src")
		if err != nil {
			t.Fatalf("RenderSafe(%s) returned error: %v", tc.name, err)
		}
		assertEqual(t, out, tc.wantOut)
		if len(events) == 0 {
			t.Fatalf("RenderSafe(%s) did not call OnFallback", tc.name)
		}
		last := events[len(events)-1]
		if last.name != tc.name || last.err == nil || !strings.Contains(last.err.Error(), tc.wantContain) {
			t.Fatalf("fallback event for %s = %#v, want error containing %q", tc.name, last, tc.wantContain)
		}
	}

	// 成功命中命名渲染器不触发回退；其脚本仍被消毒。
	before := len(events)
	out, err := reg.RenderSafe(context.Background(), "evil-success", "src")
	if err != nil || out != "<p>evil</p>" {
		t.Fatalf("RenderSafe(evil-success) = (%q, %v)", out, err)
	}
	if len(events) != before {
		t.Fatalf("successful named render should not call OnFallback, events=%#v", events)
	}

	// 注销后退回默认并通知审计。
	if !reg.Unregister("evil-success") {
		t.Fatal("Unregister failed")
	}
	out, err = reg.RenderSafe(context.Background(), "evil-success", "src")
	if err != nil || out != "<p>fallback</p>" {
		t.Fatalf("RenderSafe after unregister = (%q, %v)", out, err)
	}
	if len(events) != before+1 || events[len(events)-1].name != "evil-success" {
		t.Fatalf("expected fallback event after unregister, events=%#v", events)
	}

	// OnFallback 自身 panic 被隔离，回退渲染仍然成功。
	reg.OnFallback = func(string, error) { panic("audit sink down") }
	out, err = reg.RenderSafe(context.Background(), "ghost", "src")
	if err != nil || out != "<p>fallback</p>" {
		t.Fatalf("fallback with panicking OnFallback = (%q, %v)", out, err)
	}
}

func TestRegistryDefaultFailuresReturnError(t *testing.T) {
	reg := mustNewRegistry(t, RendererFunc(func(ctx context.Context, source string) (string, error) {
		return `<p>untrusted partial</p>`, errors.New("goldmark failed")
	}), nil)
	out, err := reg.Render(context.Background(), "src")
	if err == nil || out != "" || !strings.Contains(err.Error(), "default renderer") || !strings.Contains(err.Error(), "goldmark failed") {
		t.Fatalf("Render with failing default = (%q, %v), want empty output and wrapped error", out, err)
	}

	panicking := mustNewRegistry(t, RendererFunc(func(ctx context.Context, source string) (string, error) {
		panic("default panic")
	}), nil)
	out, err = panicking.Render(context.Background(), "src")
	if err == nil || out != "" || !strings.Contains(err.Error(), "panic") {
		t.Fatalf("Render with panicking default = (%q, %v), want empty output and panic error", out, err)
	}

	// 命名渲染器失败后，默认渲染器也失败：必须返回错误且不泄露任何半成品 HTML。
	var events int
	both := mustNewRegistry(t, RendererFunc(func(ctx context.Context, source string) (string, error) {
		return `<script>bad</script>`, errors.New("default also down")
	}), nil)
	both.OnFallback = func(name string, err error) { events++ }
	if err := both.Register("broken", RendererFunc(func(ctx context.Context, source string) (string, error) {
		return "", errors.New("named down")
	})); err != nil {
		t.Fatal(err)
	}
	out, err = both.RenderSafe(context.Background(), "broken", "src")
	if err == nil || out != "" || !strings.Contains(err.Error(), "fallback") || !strings.Contains(err.Error(), "default also down") {
		t.Fatalf("RenderSafe when fallback fails = (%q, %v)", out, err)
	}
	if events != 1 {
		t.Fatalf("OnFallback calls = %d, want 1", events)
	}
	// 缺省名也返回错误。
	out, err = both.RenderSafe(context.Background(), "ghost", "src")
	if err == nil || out != "" || events != 2 {
		t.Fatalf("RenderSafe(missing) with failing default = (%q, %v), events=%d", out, err, events)
	}
}

func TestRegistryContextCancellation(t *testing.T) {
	var namedCalls, defaultCalls, fallbackCalls int
	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	named := SourceFunc(func(source string) string {
		namedCalls++
		return "<p>named</p>"
	})
	def := SourceFunc(func(source string) string {
		defaultCalls++
		return "<p>default</p>"
	})
	reg := mustNewRegistry(t, def, nil)
	reg.OnFallback = func(string, error) { fallbackCalls++ }
	if err := reg.Register("named", named); err != nil {
		t.Fatal(err)
	}

	out, err := reg.RenderSafe(canceled, "named", "src")
	if !errors.Is(err, context.Canceled) || out != "" {
		t.Fatalf("RenderSafe with canceled ctx = (%q, %v), want context.Canceled", out, err)
	}
	if namedCalls != 0 || defaultCalls != 0 || fallbackCalls != 0 {
		t.Fatalf("canceled render must not execute renderers/fallback: named=%d default=%d fallback=%d", namedCalls, defaultCalls, fallbackCalls)
	}

	out, err = reg.Render(canceled, "src")
	if !errors.Is(err, context.Canceled) || out != "" {
		t.Fatalf("Render with canceled ctx = (%q, %v), want context.Canceled", out, err)
	}
	if defaultCalls != 0 || fallbackCalls != 0 {
		t.Fatalf("canceled default render must not execute: default=%d fallback=%d", defaultCalls, fallbackCalls)
	}

	// 命名渲染器自行返回 ctx.Err 且 ctx 确实已取消：不触发回退，直接返回取消。
	reg2 := mustNewRegistry(t, okRenderer("<p>default</p>"), nil)
	var events2 int
	reg2.OnFallback = func(string, error) { events2++ }
	if err := reg2.Register("ctx-aware", RendererFunc(func(ctx context.Context, source string) (string, error) {
		return "", ctx.Err()
	})); err != nil {
		t.Fatal(err)
	}
	out, err = reg2.RenderSafe(canceled, "ctx-aware", "src")
	if !errors.Is(err, context.Canceled) || out != "" || events2 != 0 {
		t.Fatalf("ctx-aware named cancellation = (%q, %v), events=%d", out, err, events2)
	}

	// nil ctx 被当作 Background 处理，不 panic。
	out, err = reg.Render(nil, "src")
	if err != nil || out != "<p>default</p>" || defaultCalls != 1 {
		t.Fatalf("Render(nil, src) = (%q, %v), defaultCalls=%d", out, err, defaultCalls)
	}
}

func TestRegistryAdapterErrors(t *testing.T) {
	var nilFunc RendererFunc
	if _, err := nilFunc.Render(context.Background(), "src"); err == nil {
		t.Error("nil RendererFunc.Render returned nil error")
	}
	var nilSource SourceFunc
	if _, err := nilSource.Render(context.Background(), "src"); err == nil {
		t.Error("nil SourceFunc.Render returned nil error")
	}
	called := false
	sf := SourceFunc(func(source string) string { called = true; return "<p>" + source + "</p>" })
	out, err := sf.Render(context.Background(), "x")
	if err != nil || out != "<p>x</p>" || !called {
		t.Fatalf("SourceFunc.Render = (%q, %v), called=%v", out, err, called)
	}
	rf := RendererFunc(func(ctx context.Context, source string) (string, error) { return "<p>" + source + "</p>", nil })
	out, err = rf.Render(context.Background(), "y")
	if err != nil || out != "<p>y</p>" {
		t.Fatalf("RendererFunc.Render = (%q, %v)", out, err)
	}
}

func TestRegistryUsesInjectedSanitizerForExternalImages(t *testing.T) {
	var calls []string
	san := NewSanitizer(WithExternalImages(func(src, alt string) string {
		calls = append(calls, src)
		if src == "https://cdn.example/ok.png" {
			return `<img src="https://cdn.example/ok.png" alt="` + alt + `" referrerpolicy="no-referrer" loading="lazy" decoding="async">`
		}
		return ""
	}))
	candidate := `<p>text</p><img src="https://cdn.example/ok.png" alt="允许"><img src="https://deny.example/x.png" alt="拒绝"><img src="/local.png" alt="本地"><script>bad()</script>`
	reg := mustNewRegistry(t, okRenderer(candidate), san)
	if err := reg.Register("themed", okRenderer(candidate)); err != nil {
		t.Fatal(err)
	}

	want := `<p>text</p><img src="https://cdn.example/ok.png" alt="允许" referrerpolicy="no-referrer" loading="lazy" decoding="async">拒绝<img src="/local.png" alt="本地">`
	for _, name := range []string{"", "themed", "missing-theme"} {
		out, err := reg.RenderSafe(context.Background(), name, "src")
		if err != nil {
			t.Fatalf("RenderSafe(%q): %v", name, err)
		}
		assertEqual(t, out, want)
	}
	if len(calls) != 6 {
		t.Fatalf("expected external policy applied to both images on each of 3 renders, calls=%v", calls)
	}
}

func TestRegistryConcurrentUse(t *testing.T) {
	var fallbacks atomic.Int64
	reg := mustNewRegistry(t, okRenderer(`<p>default</p><script>bad()</script>`), nil)
	reg.OnFallback = func(name string, err error) {
		if name == "" || err == nil {
			t.Errorf("unexpected fallback callback name=%q err=%v", name, err)
		}
		fallbacks.Add(1)
	}
	if err := reg.Register("n1", okRenderer(`<p>n1</p><script>x</script>`)); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("n2", okRenderer(`<p>n2</p>`)); err != nil {
		t.Fatal(err)
	}

	names := []string{"", "n1", "n2", "missing"}
	wants := []string{"<p>default</p>", "<p>n1</p>", "<p>n2</p>", "<p>default</p>"}
	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 60; i++ {
				idx := (g + i) % len(names)
				out, err := reg.RenderSafe(context.Background(), names[idx], "src")
				if err != nil {
					errCh <- fmt.Errorf("name=%q err=%v", names[idx], err)
					return
				}
				if out != wants[idx] {
					errCh <- fmt.Errorf("name=%q out=%q want=%q", names[idx], out, wants[idx])
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if got := fallbacks.Load(); got != 120 {
		t.Fatalf("fallback callbacks = %d, want 120", got)
	}
}
