package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"myblog/internal/config"
	"myblog/internal/wasm"
)

func writeTestManifest(t *testing.T, dir, manifest string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plugin.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRuntimePluginRejectsSlugMismatch(t *testing.T) {
	root := t.TempDir()
	pluginsDir := filepath.Join(root, "plugins")
	luaDir := filepath.Join(pluginsDir, "claimed-lua")
	writeTestManifest(t, luaDir, `{"slug":"other-lua","version":"1.0.0","hooks":["front_footer"]}`)
	if err := os.WriteFile(filepath.Join(luaDir, "main.lua"), []byte(`blog.on("front_footer", function(ctx) return {} end)`), 0o644); err != nil {
		t.Fatal(err)
	}
	wasmDir := filepath.Join(pluginsDir, "claimed-wasm")
	writeTestManifest(t, wasmDir, `{"slug":"other-wasm","version":"1.0.0","hooks":["front_footer"]}`)
	if err := os.WriteFile(filepath.Join(wasmDir, "plugin.wasm"), []byte("not-a-real-module"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: config.Config{PluginDir: pluginsDir}, extRuntimes: map[string]func(){}}
	for _, slug := range []string{"claimed-lua", "claimed-wasm"} {
		err := a.loadRuntimePlugin(context.Background(), slug)
		if err == nil || !strings.Contains(err.Error(), "manifest slug does not match directory slug") {
			t.Fatalf("%s: 期望清单 slug 错配错误，得到 %v", slug, err)
		}
	}
	if len(a.extRuntimes) != 0 {
		t.Fatalf("错配插件不应注册运行时: %d", len(a.extRuntimes))
	}
}

func TestReadWasmManifestBindsSlugToDirectory(t *testing.T) {
	root := t.TempDir()
	pluginsDir := filepath.Join(root, "plugins")
	writeTestManifest(t, filepath.Join(pluginsDir, "bound-wasm"), `{"slug":"bound-wasm","version":"1.0.0","hooks":["front_footer"]}`)
	writeTestManifest(t, filepath.Join(pluginsDir, "claimed-wasm"), `{"slug":"other-wasm","version":"1.0.0","hooks":["front_footer"]}`)
	a := &App{cfg: config.Config{PluginDir: pluginsDir}}
	m, digest, err := a.readWasmManifest("bound-wasm")
	if err != nil {
		t.Fatalf("匹配清单被拒绝: %v", err)
	}
	if m.Slug != "bound-wasm" || len(digest) != 64 {
		t.Fatalf("清单返回异常: slug=%q digest=%q", m.Slug, digest)
	}
	if _, _, err := a.readWasmManifest("claimed-wasm"); err == nil || !strings.Contains(err.Error(), "manifest slug does not match plugin directory") {
		t.Fatalf("错配清单应被拒绝，得到 %v", err)
	}
	if _, _, err := a.readWasmManifest("missing-dir"); err == nil {
		t.Fatal("缺失目录应返回错误")
	}
}

func TestWasmLoadPluginBoundSlugBinding(t *testing.T) {
	root := t.TempDir()
	mismatchDir := filepath.Join(root, "claimed-wasm")
	writeTestManifest(t, mismatchDir, `{"slug":"other-wasm","version":"1.0.0","hooks":["front_footer"]}`)
	if rt, err := wasm.LoadPluginBound(context.Background(), mismatchDir, nil, wasm.Grant{}, wasm.Options{}); err == nil {
		_ = rt.Close(context.Background())
		t.Fatal("Wasm 清单 slug 与目录不一致时必须拒绝加载")
	} else if !strings.Contains(err.Error(), "manifest slug does not match plugin directory") {
		t.Fatalf("错误信息不明确: %v", err)
	}

	validDir := filepath.Join("..", "..", "plugins", "hello-world-wasm")
	rt, err := wasm.LoadPluginBound(context.Background(), validDir, nil, wasm.Grant{}, wasm.Options{Timeout: wasm.MaxCallTimeout})
	if err != nil {
		t.Fatalf("匹配清单的 Wasm 插件被拒绝: %v", err)
	}
	defer rt.Close(context.Background())
	if rt.Manifest() == nil || rt.Manifest().Slug != "hello-world-wasm" {
		t.Fatalf("Manifest 异常: %#v", rt.Manifest())
	}
}

func TestValidateFilteredPostData(t *testing.T) {
	valid := func() map[string]any {
		return map[string]any{
			"title": "标题", "slug": nil, "content": "正文", "excerpt": "摘要",
			"cover": "uploads/2026/01/cover.png", "status": "published", "is_page": 0,
		}
	}
	cases := []struct {
		name      string
		mutate    func(map[string]any)
		wantField string
	}{
		{"valid baseline", nil, ""},
		{"valid empty cover", func(d map[string]any) { d["cover"] = "" }, ""},
		{"valid max title 255", func(d map[string]any) { d["title"] = strings.Repeat("字", 255) }, ""},
		{"valid max content 200000", func(d map[string]any) { d["content"] = strings.Repeat("文", 200000) }, ""},
		{"valid max excerpt 500", func(d map[string]any) { d["excerpt"] = strings.Repeat("摘", 500) }, ""},
		{"valid slug", func(d map[string]any) { d["slug"] = "my-post-1" }, ""},
		{"valid page", func(d map[string]any) { d["is_page"] = 1 }, ""},
		{"title empty", func(d map[string]any) { d["title"] = "   " }, "title"},
		{"title missing", func(d map[string]any) { delete(d, "title") }, "title"},
		{"title non-string", func(d map[string]any) { d["title"] = 42 }, "title"},
		{"title too long", func(d map[string]any) { d["title"] = strings.Repeat("字", 256) }, "title"},
		{"title nul byte", func(d map[string]any) { d["title"] = "bad\x00title" }, "title"},
		{"title invalid utf8", func(d map[string]any) { d["title"] = "bad\xff" }, "title"},
		{"content too long", func(d map[string]any) { d["content"] = strings.Repeat("文", 200001) }, "content"},
		{"content missing", func(d map[string]any) { delete(d, "content") }, "content"},
		{"excerpt too long", func(d map[string]any) { d["excerpt"] = strings.Repeat("摘", 501) }, "excerpt"},
		{"cover invalid extension", func(d map[string]any) { d["cover"] = "uploads/a.php" }, "cover"},
		{"cover outside uploads", func(d map[string]any) { d["cover"] = "/uploads/a.png" }, "cover"},
		{"cover traversal", func(d map[string]any) { d["cover"] = "uploads/../a.png" }, "cover"},
		{"cover too long", func(d map[string]any) { d["cover"] = "uploads/" + strings.Repeat("a", 255) + ".png" }, "cover"},
		{"status trash", func(d map[string]any) { d["status"] = "trash" }, "status"},
		{"status empty", func(d map[string]any) { d["status"] = "" }, "status"},
		{"slug numeric", func(d map[string]any) { d["slug"] = "12345" }, "slug"},
		{"slug empty string", func(d map[string]any) { d["slug"] = "" }, "slug"},
		{"slug invalid chars", func(d map[string]any) { d["slug"] = "Bad_Slug" }, "slug"},
		{"slug too long", func(d map[string]any) { d["slug"] = strings.Repeat("a", 101) }, "slug"},
		{"slug wrong type", func(d map[string]any) { d["slug"] = 123 }, "slug"},
		{"is_page invalid value", func(d map[string]any) { d["is_page"] = 2 }, "is_page"},
		{"is_page wrong type", func(d map[string]any) { d["is_page"] = "1" }, "is_page"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := valid()
			if tc.mutate != nil {
				tc.mutate(data)
			}
			err := validateFilteredPostData(data)
			if tc.wantField == "" {
				if err != nil {
					t.Fatalf("期望通过校验，得到 %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("期望字段 %q 校验失败", tc.wantField)
			}
			var pde *postDataValidationError
			if !errors.As(err, &pde) || pde.field != tc.wantField {
				t.Fatalf("校验错误字段 = %#v，期望 %q（err=%v）", pde, tc.wantField, err)
			}
			if strings.Contains(err.Error(), "uploads/../") {
				t.Fatalf("错误消息不应回显原始值: %v", err)
			}
		})
	}
	if err := validateFilteredPostData(nil); err == nil {
		t.Fatal("nil 数据必须被拒绝")
	}
}
