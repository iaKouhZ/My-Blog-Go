package wasm

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestAssemblyScriptHelloWorldArtifact(t *testing.T) {
	dir := filepathJoin("..", "..", "plugins", "hello-world-wasm")
	rt, err := LoadPlugin(context.Background(), dir, nil, Grant{}, Options{Timeout: MaxCallTimeout})
	if err != nil {
		t.Fatalf("load hello-world-wasm: %v", err)
	}
	defer rt.Close(context.Background())
	out, err := rt.Invoke(context.Background(), "front_footer", map[string]any{"site_name": "测试站点"})
	if err != nil {
		t.Fatalf("invoke: %v", err)
	}
	m, ok := out.(map[string]any)
	if !ok {
		t.Fatalf("expected html object, got %#v", out)
	}
	htmlOut, _ := m["html"].(string)
	if !strings.Contains(htmlOut, "Hello from AssemblyScript Wasm!") || !strings.Contains(htmlOut, "测试站点") || !strings.Contains(htmlOut, `class="wasm-hello"`) {
		t.Fatalf("unexpected output %q", htmlOut)
	}
}

func TestTinyGoAndRustHelloWorldArtifacts(t *testing.T) {
	cases := []struct {
		dir, needle string
	}{
		{"hello-world-tinygo", "Hello from TinyGo Wasm!"},
		{"hello-world-rust", "Hello from Rust Wasm!"},
	}
	for _, tc := range cases {
		t.Run(tc.dir, func(t *testing.T) {
			dir := filepathJoin("..", "..", "plugins", tc.dir)
			rt, err := LoadPlugin(context.Background(), dir, nil, Grant{}, Options{Timeout: MaxCallTimeout})
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			defer rt.Close(context.Background())
			out, err := rt.Invoke(context.Background(), "front_footer", map[string]any{"site_name": "测试站点"})
			if err != nil {
				t.Fatalf("invoke: %v", err)
			}
			m, ok := out.(map[string]any)
			if !ok {
				t.Fatalf("expected html object, got %#v", out)
			}
			htmlOut, _ := m["html"].(string)
			if !strings.Contains(htmlOut, tc.needle) || !strings.Contains(htmlOut, "测试站点") {
				t.Fatalf("unexpected output %q", htmlOut)
			}
		})
	}
}

func TestThemeRendererDemoArtifact(t *testing.T) {
	path := filepathJoin("..", "..", "web", "themes", "wasm-demo", "renderer.wasm")
	renderer, err := NewThemeRenderer(context.Background(), path, nil, Options{})
	if err != nil {
		t.Fatalf("load renderer: %v", err)
	}
	defer renderer.Close(context.Background())
	source := "# 标题\n\n正文 **粗体** 与 `code <x>`\n\n- 第一项\n- 第二项\n\n```go\nfmt.Println(\"hi\")\n```\n\n<script>alert(1)</script>"
	out, err := renderer.Render(context.Background(), source, map[string]any{"post_id": uint64(9), "language": "zh-CN"})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	for _, want := range []string{`class="wasm-renderer-output"`, "<h1>标题</h1>", "<strong>粗体</strong>", "<code>code &lt;x&gt;</code>", "<ul>", "<li>第一项</li>", `<pre><code class="language-go">fmt.Println(&quot;hi&quot;)`, "&lt;script&gt;alert(1)&lt;/script&gt;"} {
		if !strings.Contains(out, want) {
			t.Errorf("renderer output missing %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "<script>") {
		t.Fatalf("renderer emitted raw script: %s", out)
	}
	if _, err := renderer.rt.Invoke(context.Background(), "front_footer", nil); err == nil {
		t.Fatal("theme-renderer must not expose plugin Invoke")
	}
}

func filepathJoin(parts ...string) string {
	return strings.Join(parts, "/")
}

var _ = time.Second
