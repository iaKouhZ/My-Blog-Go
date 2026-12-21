package lua

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadPluginBoundAcceptsMatchingDirectorySlug(t *testing.T) {
	root := t.TempDir()
	const slug = "bound-plugin"
	dir := writePlugin(t, root, slug, manifestFor(slug, "front_footer"), `
blog.on("front_footer", function(ctx) return { ok = true } end)`)
	rt, err := LoadPluginBound(context.Background(), dir, nil, Options{Timeout: MaxTimeout})
	if err != nil {
		t.Fatalf("匹配清单与目录的插件被拒绝: %v", err)
	}
	defer rt.Close()
	if rt.Slug() != slug {
		t.Fatalf("Slug = %q，期望 %q", rt.Slug(), slug)
	}
	out, err := rt.Invoke(context.Background(), "front_footer", nil)
	if err != nil {
		t.Fatalf("Invoke 失败: %v", err)
	}
	if m, ok := out.(map[string]any); !ok || m["ok"] != true {
		t.Fatalf("返回值异常: %#v", out)
	}

	// 末尾分隔符不影响目录名识别。
	withSep := dir + string(os.PathSeparator)
	rt2, err := LoadPluginBound(context.Background(), withSep, nil, Options{Timeout: MaxTimeout})
	if err != nil {
		t.Fatalf("带末尾分隔符的匹配目录被拒绝: %v", err)
	}
	rt2.Close()
}

func TestLoadPluginBoundRejectsMismatchedDirectorySlug(t *testing.T) {
	root := t.TempDir()
	dir := writePlugin(t, root, "claimed-slug", manifestFor("other-slug", "front_footer"), `
blog.on("front_footer", function(ctx) return { ok = true } end)`)
	rt, err := LoadPluginBound(context.Background(), dir, nil, Options{Timeout: MaxTimeout})
	if err == nil {
		rt.Close()
		t.Fatal("清单 slug 与目录名不一致时必须拒绝加载")
	}
	le := requireLuaError(t, err, CodeManifest)
	if !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("errors.Is(ErrInvalidManifest) 为 false: %v", err)
	}
	if !strings.Contains(le.Message, "slug") || !strings.Contains(le.Message, "目录") {
		t.Fatalf("错误消息应清晰说明清单与目录不一致: %q", le.Message)
	}
	requireNoPathLeak(t, err, root, dir, "plugin.json", "main.lua")
}

func TestLoadPluginBoundRejectsManifestFromOtherDirectory(t *testing.T) {
	root := t.TempDir()
	// 将真实插件目录复制为另一个名字，清单仍声明旧身份，加载必须失败。
	src := writePlugin(t, root, "real-slug", manifestFor("real-slug", "front_footer"), `
blog.on("front_footer", function(ctx) return { ok = true } end)`)
	dst := filepath.Join(root, "alias-slug")
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"plugin.json", "main.lua"} {
		data, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rt, err := LoadPluginBound(context.Background(), dst, nil, Options{Timeout: MaxTimeout})
	if err == nil {
		rt.Close()
		t.Fatal("复制改名的插件目录必须被拒绝加载")
	}
	requireLuaError(t, err, CodeManifest)
}
