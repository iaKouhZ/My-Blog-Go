package lua

import (
	"context"
	"errors"
	"fmt"
	"html"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestHostAPIsAndScoping(t *testing.T) {
	host := newMemHost()
	host.opts["demo"] = map[string]string{"greeting": "hello"}
	host.trans["greet"] = "%s/%s/%s"
	script := `
blog.on("front_footer", function(ctx)
  if ctx.phase == "read" then
    local existing = blog.option_get("greeting")
    local missing = blog.option_get("missing")
    return {
      existing = existing,
      missing_is_nil = (missing == nil),
      escaped = blog.util.html_escape(ctx.html),
      slug_ok = blog.util.slug_valid(ctx.slug),
      slug_bad = blog.util.slug_valid("Bad Slug!"),
      slug_long = blog.util.slug_valid(string.rep("a", 65)),
      time = blog.util.time_format(0, "2006-01-02 15:04:05"),
      time_default = blog.util.time_format(0),
    }
  elseif ctx.phase == "write" then
    return { set_ok = blog.option_set("greeting", "你好") }
  elseif ctx.phase == "log" then
    assert(blog.log("greeting", "success", "updated by plugin") == nil, "log returns nil")
    blog.log("quiet", "ok")
    return "logged"
  elseif ctx.phase == "get" then
    return { greeting = blog.option_get("greeting"), text = blog.t("greet", ctx.name, 2, true) }
  end
  return "unknown-phase"
end)
`
	rt := loadSingleHook(t, "demo", "front_footer", script, host, Options{Timeout: MaxTimeout})
	rawHTML := `<b>"a" & 'b'</b>`
	invoke := func(ctx map[string]any) any {
		t.Helper()
		out, err := rt.Invoke(context.Background(), "front_footer", ctx)
		if err != nil {
			t.Fatalf("Invoke(%v) 失败: %v", ctx["phase"], err)
		}
		return out
	}
	got := invoke(map[string]any{
		"phase": "read", "slug": "good-slug-1", "html": rawHTML,
	})
	read, ok := got.(map[string]any)
	if !ok {
		t.Fatalf("返回类型 = %T", got)
	}
	if read["existing"] != "hello" || read["missing_is_nil"] != true {
		t.Fatalf("option_get 结果异常: %#v", read)
	}
	wantTime := time.Unix(0, 0).In(time.Local).Format("2006-01-02 15:04:05")
	if read["escaped"] != html.EscapeString(rawHTML) {
		t.Fatalf("html_escape = %q，期望 %q", read["escaped"], html.EscapeString(rawHTML))
	}
	if read["slug_ok"] != true || read["slug_bad"] != false || read["slug_long"] != false {
		t.Fatalf("slug_valid 结果异常: %#v", read)
	}
	if read["time"] != wantTime || read["time_default"] != wantTime {
		t.Fatalf("time_format = %q/%q，期望 %q", read["time"], read["time_default"], wantTime)
	}

	write := invoke(map[string]any{"phase": "write"})
	if m, ok := write.(map[string]any); !ok || m["set_ok"] != true {
		t.Fatalf("option_set 返回值异常: %#v", write)
	}
	if logged := invoke(map[string]any{"phase": "log"}); logged != "logged" {
		t.Fatalf("log phase 返回异常: %#v", logged)
	}
	after := invoke(map[string]any{"phase": "get", "name": "Alice"})
	getMap, ok := after.(map[string]any)
	if !ok || getMap["greeting"] != "你好" || getMap["text"] != "Alice/2/true" {
		t.Fatalf("翻译/选项结果异常: %#v", after)
	}

	opts, logs, gets, sets, tcalls := host.snapshot()
	if !reflect.DeepEqual(opts["demo"], map[string]string{"greeting": "你好"}) {
		t.Fatalf("宿主选项 = %#v", opts)
	}
	if len(sets) != 1 || sets[0].slug != "demo" || sets[0].key != "greeting" {
		t.Fatalf("option_set 调用异常: %#v", sets)
	}
	if len(gets) != 3 || gets[0].slug != "demo" || gets[0].key != "greeting" ||
		gets[1].key != "missing" || gets[2].key != "greeting" {
		t.Fatalf("option_get 调用异常: %#v", gets)
	}
	for _, c := range gets {
		if c.slug != "demo" {
			t.Fatalf("option_get 使用了非插件归属: %#v", c)
		}
	}
	wantLogs := []LogEntry{
		{Slug: "demo", Action: "greeting", Result: "success", Detail: "updated by plugin"},
		{Slug: "demo", Action: "quiet", Result: "ok", Detail: ""},
	}
	if !reflect.DeepEqual(logs, wantLogs) {
		t.Fatalf("日志 = %#v，期望 %#v", logs, wantLogs)
	}
	if len(tcalls) != 1 || tcalls[0].slug != "demo" || tcalls[0].key != "greet" ||
		!reflect.DeepEqual(tcalls[0].args, []string{"Alice", "2", "true"}) {
		t.Fatalf("翻译调用异常: %#v", tcalls)
	}
}

func TestPluginOptionScopingAcrossPlugins(t *testing.T) {
	host := newMemHost()
	script := `
blog.on("front_footer", function(ctx)
  local prev = blog.option_get("greeting") or ""
  assert(blog.option_set("greeting", ctx.tag))
  return { prev = prev }
end)`
	root := t.TempDir()
	alpha := loadTestPlugin(t, writePlugin(t, root, "alpha", manifestFor("alpha", "front_footer"), script), host, Options{Timeout: MaxTimeout})
	beta := loadTestPlugin(t, writePlugin(t, root, "beta", manifestFor("beta", "front_footer"), script), host, Options{Timeout: MaxTimeout})

	invoke := func(rt *Runtime, tag string) map[string]any {
		t.Helper()
		out, err := rt.Invoke(context.Background(), "front_footer", map[string]any{"tag": tag})
		if err != nil {
			t.Fatalf("Invoke 失败: %v", err)
		}
		return out.(map[string]any)
	}
	a1 := invoke(alpha, "from-alpha")
	b1 := invoke(beta, "from-beta")
	a2 := invoke(alpha, "from-alpha-2")
	if a1["prev"] != "" {
		t.Fatalf("alpha 首次结果异常: %#v", a1)
	}
	if b1["prev"] != "" {
		t.Fatalf("beta 首次结果异常（可能读到了 alpha 的选项）: %#v", b1)
	}
	if a2["prev"] != "from-alpha" {
		t.Fatalf("alpha 再次结果异常: %#v", a2)
	}
	opts, _, _, sets, _ := host.snapshot()
	if !reflect.DeepEqual(opts["alpha"], map[string]string{"greeting": "from-alpha-2"}) ||
		!reflect.DeepEqual(opts["beta"], map[string]string{"greeting": "from-beta"}) {
		t.Fatalf("按 slug 分区的选项异常: %#v", opts)
	}
	if len(sets) != 3 || sets[0].slug != "alpha" || sets[1].slug != "beta" || sets[2].slug != "alpha" {
		t.Fatalf("option_set 归属异常: %#v", sets)
	}
	// 插件脚本无法凭空访问宿主 map 或其他插件数据：同一 host 下 alpha/beta 互不影响。
	for slug := range opts {
		if slug != "alpha" && slug != "beta" {
			t.Fatalf("出现非预期归属: %q", slug)
		}
	}
}

func TestHostAPIInputValidation(t *testing.T) {
	host := newMemHost()
	script := `
local function fails(fn)
  local ok = pcall(fn)
  return not ok
end
assert(fails(function() return blog.option_get("Bad Key!") end), "bad get key")
assert(fails(function() return blog.option_get("../other") end), "traversal-like get key")
assert(fails(function() return blog.option_set("Bad Key!", "v") end), "bad set key")
assert(fails(function() return blog.option_set("greeting", string.rep("x", 5000)) end), "long option value")
assert(fails(function() return blog.option_set("greeting", {}) end), "table option value")
assert(fails(function() blog.log("", "ok", "d") end), "empty log action")
assert(fails(function() blog.log("a", "", "d") end), "empty log result")
assert(fails(function() blog.log("a", "ok", string.rep("d", 2000)) end), "long log detail")
assert(fails(function() blog.log("a", "ok", {}) end), "table log detail")
assert(fails(function() return blog.t("bad key!", "x") end), "bad translation key")
assert(fails(function() return blog.t("greet", {}) end), "table translation arg")
assert(fails(function() return blog.t("greet", string.rep("x", 300)) end), "long translation arg")
assert(fails(function() return blog.t("greet", "a", "b", "c", "d", "e", "f", "g", "h", "i") end), "too many translation args")
assert(fails(function() return blog.util.html_escape({}) end), "table html_escape")
assert(fails(function() return blog.util.html_escape(string.rep("x", 70000)) end), "long html_escape")
assert(fails(function() return blog.util.slug_valid({}) end), "table slug_valid")
assert(fails(function() return blog.util.time_format("0") end), "string timestamp")
assert(fails(function() return blog.util.time_format(1.5) end), "fractional timestamp")
assert(fails(function() return blog.util.time_format(0, string.rep("x", 100)) end), "long time layout")
assert(blog.option_get("missing") == nil, "valid missing get")
assert(blog.util.slug_valid("abc-def-123") == true, "valid slug")
assert(blog.util.slug_valid("") == false, "empty slug")
assert(blog.util.slug_valid("UPPER") == false, "uppercase slug")
assert(blog.util.time_format(0, "") == "", "empty layout")
blog.on("front_footer", function(ctx) return { ok = true } end)
`
	rt := loadSingleHook(t, "validation", "front_footer", script, host, Options{Timeout: MaxTimeout})
	if _, err := rt.Invoke(context.Background(), "front_footer", nil); err != nil {
		t.Fatalf("Invoke 失败: %v", err)
	}
	_, logs, gets, sets, tcalls := host.snapshot()
	if len(logs) != 0 || len(sets) != 0 || len(tcalls) != 0 {
		t.Fatalf("非法参数不应触达宿主: logs=%v sets=%v tcalls=%v", logs, sets, tcalls)
	}
	if len(gets) != 1 || gets[0].key != "missing" {
		t.Fatalf("只有合法的 option_get 应触达宿主: %v", gets)
	}
}

func TestNilHostOnlyBreaksHostAPIs(t *testing.T) {
	script := `
local function fails(fn) return not pcall(fn) end
assert(fails(function() return blog.option_get("k") end))
assert(fails(function() return blog.option_set("k", "v") end))
assert(fails(function() blog.log("a", "b", "c") end))
assert(fails(function() return blog.t("k") end))
blog.on("front_footer", function(ctx)
  return { escaped = blog.util.html_escape("<a>"), valid = blog.util.slug_valid("abc") }
end)`
	rt := loadSingleHook(t, "nil-host", "front_footer", script, nil, Options{})
	out, err := rt.Invoke(context.Background(), "front_footer", nil)
	if err != nil {
		t.Fatalf("无宿主时 util/on 仍应可用: %v", err)
	}
	got := out.(map[string]any)
	if got["escaped"] != "&lt;a&gt;" || got["valid"] != true {
		t.Fatalf("util 返回异常: %#v", got)
	}
}

func TestReturnConversionAllowedAndRejected(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		want    any
		wantErr ErrorCode
		opts    Options
	}{
		{name: "string map", body: `return { allow = false, message = "hello", nested = { a = "b" } }`,
			want: map[string]any{"allow": false, "message": "hello", "nested": map[string]any{"a": "b"}}},
		{name: "array", body: `return { "a", "b", "c" }`, want: []any{"a", "b", "c"}},
		{name: "array of maps", body: `return { { id = "1" }, { id = "2" } }`,
			want: []any{map[string]any{"id": "1"}, map[string]any{"id": "2"}}},
		{name: "boolean true", body: `return true`, want: true},
		{name: "boolean false", body: `return false`, want: false},
		{name: "string", body: `return "plain"`, want: "plain"},
		{name: "no return", body: `local x = 1`, want: nil},
		{name: "explicit nil", body: `return nil`, want: nil},
		{name: "empty table", body: `return {}`, want: map[string]any{}},
		{name: "number top-level", body: `return 42`, wantErr: CodeInvalidReturn},
		{name: "number in table", body: `return { code = 1 }`, wantErr: CodeInvalidReturn},
		{name: "function top-level", body: `return function() end`, wantErr: CodeInvalidReturn},
		{name: "function in table", body: `return { cb = function() end }`, wantErr: CodeInvalidReturn},
		{name: "cyclic table", body: `local t = {}; t.self = t; return t`, wantErr: CodeInvalidReturn},
		{name: "mixed keys", body: `return { a = "x", [1] = "y" }`, wantErr: CodeInvalidReturn},
		{name: "sparse array", body: `return { [1] = "a", [3] = "c" }`, wantErr: CodeInvalidReturn},
		{name: "zero index", body: `return { [0] = "z", [1] = "a" }`, wantErr: CodeInvalidReturn},
		{name: "non-integer key", body: `return { [1.5] = "x" }`, wantErr: CodeInvalidReturn},
		{name: "boolean key", body: `return { [true] = "x" }`, wantErr: CodeInvalidReturn},
		{name: "invalid utf8 string", body: `return string.char(255)`, wantErr: CodeInvalidReturn},
		{name: "invalid utf8 key", body: `return { [string.char(255)] = "x" }`, wantErr: CodeInvalidReturn},
		{name: "too deep", body: `local t = "leaf"; for i = 1, 18 do t = { x = t } end; return t`, wantErr: CodeInvalidReturn},
		{name: "too large string", body: `return string.rep("a", 1048576) .. "a"`, wantErr: CodeInvalidReturn, opts: Options{Timeout: MaxTimeout}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			script := "blog.on(\"front_footer\", function(ctx)\n" + tc.body + "\nend)"
			rt := loadSingleHook(t, "return-case", "front_footer", script, nil, tc.opts)
			out, err := rt.Invoke(context.Background(), "front_footer", nil)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("期望 %s，但返回 (%#v, nil)", tc.wantErr, out)
				}
				le := requireLuaError(t, err, tc.wantErr)
				if tc.wantErr == CodeInvalidReturn && !errors.Is(err, ErrInvalidReturn) {
					t.Fatalf("errors.Is(ErrInvalidReturn) 为 false: %v", err)
				}
				requireNoPathLeak(t, err)
				if strings.Contains(le.Error(), "0x") || strings.Contains(le.Error(), "function:") {
					t.Fatalf("返回值错误不应包含 Lua 对象地址: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Invoke 失败: %v", err)
			}
			if !reflect.DeepEqual(out, tc.want) {
				t.Fatalf("返回 = %#v (%T)，期望 %#v", out, out, tc.want)
			}
		})
	}
}

func TestContextCopySemanticsAndRejection(t *testing.T) {
	script := `
blog.on("front_footer", function(ctx)
  assert(type(ctx) == "table", "ctx is a Lua table")
  assert(ctx.count == 0 and ctx.title == "hi" and ctx.flag == true and ctx.ratio == 1.5)
  assert(ctx.missing == nil and ctx.nil_field == nil)
  assert(ctx.tags[1] == "go" and ctx.tags[2] == "lua" and #ctx.tags == 2)
  assert(ctx.author.name == "alice" and ctx.author.rank == 1)
  assert(ctx.settings.theme == "dark" and ctx.bytes == "你好")
  local observed = tostring(ctx.count) .. "/" .. ctx.title .. "/" .. ctx.author.name .. "/" .. ctx.tags[2] .. "/" .. ctx.settings.theme
  ctx.count = 999
  ctx.title = "hacked"
  ctx.author.name = "mallory"
  ctx.tags[3] = "injected"
  ctx.new_field = "new"
  return { observed = observed, mutated = tostring(ctx.count) .. "/" .. ctx.author.name .. "/" .. ctx.tags[3] }
end)`
	rt := loadSingleHook(t, "ctx-copy", "front_footer", script, nil, Options{})
	source := func() map[string]any {
		return map[string]any{
			"count":     0,
			"title":     "hi",
			"flag":      true,
			"ratio":     1.5,
			"nil_field": nil,
			"tags":      []string{"go", "lua"},
			"author":    map[string]any{"name": "alice", "rank": 1},
			"settings":  map[string]string{"theme": "dark"},
			"bytes":     []byte("你好"),
		}
	}
	ctxTable := source()
	wantOriginal := source()
	for i := 0; i < 2; i++ {
		out, err := rt.Invoke(context.Background(), "front_footer", ctxTable)
		if err != nil {
			t.Fatalf("Invoke #%d 失败: %v", i, err)
		}
		got := out.(map[string]any)
		if got["observed"] != "0/hi/alice/lua/dark" {
			t.Fatalf("Invoke #%d 看到被污染/错误的上下文: %#v", i, got)
		}
		if got["mutated"] != "999/mallory/injected" {
			t.Fatalf("Invoke #%d 脚本内修改未生效: %#v", i, got)
		}
	}
	if !reflect.DeepEqual(ctxTable, wantOriginal) {
		t.Fatalf("Lua 脚本修改反向污染了 Go 上下文: %#v", ctxTable)
	}

	// nil 上下文表按空表传入。
	rtNil := loadSingleHook(t, "ctx-nil", "front_footer", `
blog.on("front_footer", function(ctx)
  assert(type(ctx) == "table" and next(ctx) == nil)
  return "empty-ok"
end)`, nil, Options{})
	out, err := rtNil.Invoke(context.Background(), "front_footer", nil)
	if err != nil || out != "empty-ok" {
		t.Fatalf("nil 上下文表应变为空表: out=%#v err=%v", out, err)
	}

	// 不支持的 Go 类型与非法内容一律拒绝，且运行时保持可用。
	badCases := []struct {
		name string
		ctx  map[string]any
	}{
		{"channel", map[string]any{"ch": make(chan int)}},
		{"struct", map[string]any{"s": struct{ X int }{1}}},
		{"pointer", map[string]any{"p": new(int)}},
		{"func", map[string]any{"f": func() {}}},
		{"int-key map", map[string]any{"m": map[int]string{1: "x"}}},
		{"NaN", map[string]any{"n": math.NaN()}},
		{"Inf", map[string]any{"n": math.Inf(1)}},
		{"large int", map[string]any{"n": int64(1)<<53 + 1}},
		{"invalid utf8 string", map[string]any{"s": "\xff"}},
		{"invalid utf8 bytes", map[string]any{"b": []byte{0xff}}},
		{"too many nodes", map[string]any{"items": make([]any, maxValueNodes+1)}},
	}
	goodScript := `
blog.on("front_footer", function(ctx) return { ok = tostring(ctx.post_id) } end)`
	rtGood := loadSingleHook(t, "ctx-reject", "front_footer", goodScript, nil, Options{})
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := rtGood.Invoke(context.Background(), "front_footer", tc.ctx)
			if err == nil {
				t.Fatalf("期望转换失败，得到 %#v", out)
			}
			requireLuaError(t, err, CodeInvalidArgument)
			if !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("errors.Is(ErrInvalidArgument) 为 false: %v", err)
			}
			requireNoPathLeak(t, err)
		})
	}
	cyclic := map[string]any{}
	cyclic["self"] = cyclic
	_, err = rtGood.Invoke(context.Background(), "front_footer", cyclic)
	requireLuaError(t, err, CodeInvalidArgument)

	out, err = rtGood.Invoke(context.Background(), "front_footer", map[string]any{"post_id": 7})
	if err != nil {
		t.Fatalf("转换失败后运行时不可用: %v", err)
	}
	if got := out.(map[string]any)["ok"]; got != "7" {
		t.Fatalf("后续正常调用结果异常: %#v", out)
	}
}

func TestManifestValidation(t *testing.T) {
	goodScript := `blog.on("front_footer", function(ctx) return { ok = true } end)`
	valid := `{"slug":"good-plugin","name":"Good","version":"1.2.3-beta.1","description":"demo",` +
		`"hooks":["front_footer"],"capabilities":[],"default_options":{"greeting":"hello","max_items":"10"}}`
	dir := writePlugin(t, t.TempDir(), "plugin", valid, goodScript)
	rt, err := LoadPlugin(context.Background(), dir, nil, Options{})
	if err != nil {
		t.Fatalf("合法完整清单被拒绝: %v", err)
	}
	defer rt.Close()
	m := rt.Manifest()
	if m.Slug != "good-plugin" || m.Version != "1.2.3-beta.1" || m.Name != "Good" ||
		!reflect.DeepEqual(m.Hooks, []string{"front_footer"}) ||
		!reflect.DeepEqual(m.DefaultOptions, map[string]string{"greeting": "hello", "max_items": "10"}) {
		t.Fatalf("Manifest 内容异常: %#v", m)
	}
	// Manifest 返回副本：修改不会影响运行时。
	m.Hooks[0] = "admin_head"
	m.DefaultOptions["greeting"] = "hacked"
	if again := rt.Manifest(); again.Hooks[0] != "front_footer" || again.DefaultOptions["greeting"] != "hello" {
		t.Fatalf("Manifest 副本被外部修改: %#v", again)
	}
	if rt.timeout != DefaultTimeout || rt.instructions != DefaultInstructionLimit {
		t.Fatalf("零值 Options 未使用默认限额: %v/%d", rt.timeout, rt.instructions)
	}
	if got := rt.Slug(); got != "good-plugin" {
		t.Fatalf("Slug = %q", got)
	}

	long64 := strings.Repeat("a", 64)
	invalid := []struct {
		name     string
		manifest string
	}{
		{"uppercase slug", `{"slug":"BadSlug","version":"1.0.0","hooks":["front_footer"]}`},
		{"path traversal slug", `{"slug":"../evil","version":"1.0.0","hooks":["front_footer"]}`},
		{"slash slug", `{"slug":"a/b","version":"1.0.0","hooks":["front_footer"]}`},
		{"backslash slug", `{"slug":"a\\b","version":"1.0.0","hooks":["front_footer"]}`},
		{"empty slug", `{"slug":"","version":"1.0.0","hooks":["front_footer"]}`},
		{"too long slug", fmt.Sprintf(`{"slug":%q,"version":"1.0.0","hooks":["front_footer"]}`, strings.Repeat("a", 65))},
		{"dot slug", `{"slug":".","version":"1.0.0","hooks":["front_footer"]}`},
		{"missing version", `{"slug":"ok-slug","hooks":["front_footer"]}`},
		{"bad version", `{"slug":"ok-slug","version":"1.2","hooks":["front_footer"]}`},
		{"version v prefix", `{"slug":"ok-slug","version":"v1.0.0","hooks":["front_footer"]}`},
		{"version injection", `{"slug":"ok-slug","version":"1.0.0; DROP","hooks":["front_footer"]}`},
		{"version too long", fmt.Sprintf(`{"slug":"ok-slug","version":"1.0.0-%s","hooks":["front_footer"]}`, strings.Repeat("a", 30))},
		{"empty hooks", `{"slug":"ok-slug","version":"1.0.0","hooks":[]}`},
		{"missing hooks", `{"slug":"ok-slug","version":"1.0.0"}`},
		{"hooks wrong type", `{"slug":"ok-slug","version":"1.0.0","hooks":"front_footer"}`},
		{"duplicate hooks", `{"slug":"ok-slug","version":"1.0.0","hooks":["front_footer","front_footer"]}`},
		{"unknown hook", `{"slug":"ok-slug","version":"1.0.0","hooks":["custom_hook"]}`},
		{"send_verify_code hook", `{"slug":"ok-slug","version":"1.0.0","hooks":["send_verify_code"]}`},
		{"verify_code_check hook", `{"slug":"ok-slug","version":"1.0.0","hooks":["verify_code_check"]}`},
		{"route_parse hook", `{"slug":"ok-slug","version":"1.0.0","hooks":["route_parse"]}`},
		{"auth_form_footer hook", `{"slug":"ok-slug","version":"1.0.0","hooks":["auth_form_footer"]}`},
		{"admin_head hook", `{"slug":"ok-slug","version":"1.0.0","hooks":["admin_head"]}`},
		{"admin_footer hook", `{"slug":"ok-slug","version":"1.0.0","hooks":["admin_footer"]}`},
		{"admin_menu hook", `{"slug":"ok-slug","version":"1.0.0","hooks":["admin_menu"]}`},
		{"password_blacklist hook", `{"slug":"ok-slug","version":"1.0.0","hooks":["password_blacklist"]}`},
		{"user_register hook", `{"slug":"ok-slug","version":"1.0.0","hooks":["user_register"]}`},
		{"password_reset hook", `{"slug":"ok-slug","version":"1.0.0","hooks":["password_reset"]}`},
		{"front_route hook", `{"slug":"ok-slug","version":"1.0.0","hooks":["front_route_qq_start"]}`},
		{"db_query capability-like hook", `{"slug":"ok-slug","version":"1.0.0","hooks":["db_query"]}`},
		{"http capability", `{"slug":"ok-slug","version":"1.0.0","hooks":["front_footer"],"capabilities":["http_fetch"]}`},
		{"storage capability", `{"slug":"ok-slug","version":"1.0.0","hooks":["front_footer"],"capabilities":["storage"]}`},
		{"capabilities object", `{"slug":"ok-slug","version":"1.0.0","hooks":["front_footer"],"capabilities":{"storage":true}}`},
		{"capabilities string", `{"slug":"ok-slug","version":"1.0.0","hooks":["front_footer"],"capabilities":"storage"}`},
		{"unknown field", `{"slug":"ok-slug","version":"1.0.0","hooks":["front_footer"],"exec":"os.execute"}`},
		{"trailing json", `{"slug":"ok-slug","version":"1.0.0","hooks":["front_footer"]} {"x":1}`},
		{"array instead of object", `["ok-slug"]`},
		{"null manifest", `null`},
		{"bad option key", `{"slug":"ok-slug","version":"1.0.0","hooks":["front_footer"],"default_options":{"Bad Key":"v"}}`},
		{"long option value", fmt.Sprintf(`{"slug":"ok-slug","version":"1.0.0","hooks":["front_footer"],"default_options":{"k":%q}}`, strings.Repeat("v", MaxOptionValueBytes+1))},
		{"invalid json", `{"slug":"ok-slug",`},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			d := writePlugin(t, t.TempDir(), "plugin", tc.manifest, goodScript)
			rt, err := LoadPlugin(context.Background(), d, nil, Options{})
			if err == nil {
				rt.Close()
				t.Fatalf("应拒绝非法清单: %s", tc.manifest)
			}
			le := requireLuaError(t, err, CodeManifest)
			if !errors.Is(err, ErrInvalidManifest) {
				t.Fatalf("errors.Is(ErrInvalidManifest) 为 false: %v", err)
			}
			// 清单校验消息不应回显原始危险输入或绝对路径。
			if strings.Contains(le.Error(), string(os.PathSeparator)) || strings.Contains(le.Error(), "..") ||
				strings.Contains(le.Error(), "BadSlug") {
				t.Fatalf("清单错误不应包含路径/原始 slug: %v", le.Error())
			}
			requireNoPathLeak(t, err, d)
		})
	}

	// 64 字节 slug 合法；清单不要求目录名等于 slug。
	valid64 := fmt.Sprintf(`{"slug":%q,"version":"1.0.0","hooks":["front_footer","post_content","comment_pre_save"]}`, long64)
	rt64, err := LoadPlugin(context.Background(), writePlugin(t, t.TempDir(), "x", valid64, `
blog.on("front_footer", function(ctx) return { ok = true } end)`), nil, Options{})
	if err != nil {
		t.Fatalf("64 字节合法 slug 被拒绝: %v", err)
	}
	defer rt64.Close()
	if rt64.Slug() != long64 {
		t.Fatalf("slug = %q", rt64.Slug())
	}

	// 文件层问题。
	t.Run("missing manifest", func(t *testing.T) {
		d := writePlugin(t, t.TempDir(), "plugin", "", goodScript)
		_, err := LoadPlugin(context.Background(), d, nil, Options{})
		requireLuaError(t, err, CodeManifest)
	})
	t.Run("missing main.lua", func(t *testing.T) {
		d := writePlugin(t, t.TempDir(), "plugin", manifestFor("no-script", "front_footer"), "")
		_, err := LoadPlugin(context.Background(), d, nil, Options{})
		requireLuaError(t, err, CodeScript)
		if !errors.Is(err, ErrInvalidScript) {
			t.Fatalf("errors.Is(ErrInvalidScript) 为 false: %v", err)
		}
	})
	t.Run("main.lua is directory", func(t *testing.T) {
		d := writePlugin(t, t.TempDir(), "plugin", manifestFor("dir-script", "front_footer"), "")
		if err := os.Mkdir(filepath.Join(d, "main.lua"), 0o755); err != nil {
			t.Fatal(err)
		}
		_, err := LoadPlugin(context.Background(), d, nil, Options{})
		requireLuaError(t, err, CodeScript)
	})
	t.Run("oversized main.lua", func(t *testing.T) {
		big := "-- " + strings.Repeat("x", int(MaxScriptBytes)) + "\n"
		d := writePlugin(t, t.TempDir(), "plugin", manifestFor("big-script", "front_footer"), big)
		_, err := LoadPlugin(context.Background(), d, nil, Options{})
		requireLuaError(t, err, CodeScript)
	})
	t.Run("oversized manifest", func(t *testing.T) {
		big := manifestFor("big-manifest", "front_footer") + strings.Repeat(" ", int(MaxManifestBytes))
		d := writePlugin(t, t.TempDir(), "plugin", big, goodScript)
		_, err := LoadPlugin(context.Background(), d, nil, Options{})
		requireLuaError(t, err, CodeManifest)
	})
	t.Run("symlinked main.lua rejected", func(t *testing.T) {
		root := t.TempDir()
		outside := filepath.Join(root, "outside.lua")
		if err := os.WriteFile(outside, []byte(goodScript), 0o644); err != nil {
			t.Fatal(err)
		}
		d := writePlugin(t, root, "plugin", manifestFor("link-script", "front_footer"), "")
		if err := os.Symlink(outside, filepath.Join(d, "main.lua")); err != nil {
			t.Skipf("当前环境无法创建符号链接: %v", err)
		}
		_, err := LoadPlugin(context.Background(), d, nil, Options{})
		requireLuaError(t, err, CodeScript)
	})
	t.Run("empty dir", func(t *testing.T) {
		_, err := LoadPlugin(context.Background(), "   ", nil, Options{})
		requireLuaError(t, err, CodeManifest)
	})
}

func TestAllowedHooksWhitelist(t *testing.T) {
	hooks := AllowedHooks()
	want := []string{
		"comment_area_state", "comment_before_save", "comment_pre_save", "comment_write_allowed",
		"front_footer", "front_head", "post_content", "post_deleted", "post_pre_save", "post_saved",
	}
	sort.Strings(want)
	if !reflect.DeepEqual(hooks, want) {
		t.Fatalf("AllowedHooks = %v，期望 %v", hooks, want)
	}
	hooks[0] = "hacked"
	if again := AllowedHooks(); again[0] != "comment_area_state" {
		t.Fatalf("AllowedHooks 未返回副本: %v", again)
	}
	for _, forbidden := range []string{"send_verify_code", "verify_code_check", "route_parse", "admin_head", "admin_footer", "auth_form_footer", "password_blacklist"} {
		for _, h := range AllowedHooks() {
			if h == forbidden {
				t.Fatalf("L2 白名单不应包含安全敏感钩子 %s", forbidden)
			}
		}
	}
}

func TestOptionsNormalization(t *testing.T) {
	cases := []struct {
		name string
		in   Options
		want limits
	}{
		{"zero uses defaults", Options{}, limits{timeout: DefaultTimeout, instructions: DefaultInstructionLimit}},
		{"negative uses defaults", Options{Timeout: -time.Second, InstructionLimit: -1}, limits{timeout: DefaultTimeout, instructions: DefaultInstructionLimit}},
		{"custom within bounds", Options{Timeout: 100 * time.Millisecond, InstructionLimit: 100_000}, limits{timeout: 100 * time.Millisecond, instructions: 100_000}},
		{"over max clamped", Options{Timeout: 5 * time.Second, InstructionLimit: 1 << 40}, limits{timeout: MaxTimeout, instructions: MaxInstructionLimit}},
		{"exact max kept", Options{Timeout: MaxTimeout, InstructionLimit: MaxInstructionLimit}, limits{timeout: MaxTimeout, instructions: MaxInstructionLimit}},
	}
	for _, tc := range cases {
		if got := tc.in.normalize(); got != tc.want {
			t.Errorf("%s: normalize = %+v，期望 %+v", tc.name, got, tc.want)
		}
	}
	rt := loadSingleHook(t, "limits", "front_footer",
		`blog.on("front_footer", function(ctx) return { ok = true } end)`, nil,
		Options{Timeout: 5 * time.Second, InstructionLimit: 1 << 40})
	if rt.timeout != MaxTimeout || rt.instructions != MaxInstructionLimit {
		t.Fatalf("运行时未截断到上限: %v/%d", rt.timeout, rt.instructions)
	}
}

func TestHostErrorsAcrossAPIs(t *testing.T) {
	script := `
blog.on("front_footer", function(ctx) blog.log("a", "b", "c") end)
blog.on("front_head", function(ctx) blog.option_set("k", "v") end)
blog.on("post_content", function(ctx) return blog.t("k") end)
blog.on("comment_pre_save", function(ctx)
  local ok, err = pcall(function() return blog.option_get("k") end)
  return { caught = not ok, message_hidden = not string.find(tostring(err), "secret", 1, true) }
end)`
	dir := writePlugin(t, t.TempDir(), "plugin",
		manifestFor("host-errors", "front_footer", "front_head", "post_content", "comment_pre_save"), script)
	host := &errHost2{
		getErr: errors.New("get secret-token"),
		setErr: errors.New("set secret-token"),
		logErr: errors.New("log secret-token"),
		tErr:   errors.New("t secret-token"),
	}
	rt := loadTestPlugin(t, dir, host, Options{Timeout: MaxTimeout})
	for _, hook := range []string{"front_footer", "front_head", "post_content"} {
		_, err := rt.Invoke(context.Background(), hook, nil)
		le := requireLuaError(t, err, CodeHost)
		if !errors.Is(err, ErrHost) {
			t.Fatalf("%s: errors.Is(ErrHost) 为 false: %v", hook, err)
		}
		if strings.Contains(le.Error(), "secret-token") {
			t.Fatalf("%s: 宿主错误细节泄露: %v", hook, err)
		}
		if le.Cause == nil || !strings.Contains(le.Cause.Error(), "secret-token") {
			t.Fatalf("%s: Cause 应保留宿主错误: %v", hook, le.Cause)
		}
	}
	// 脚本用 pcall 捕获宿主错误后继续正常执行：调用应整体成功，且错误文本不含宿主细节。
	out, err := rt.Invoke(context.Background(), "comment_pre_save", nil)
	if err != nil {
		t.Fatalf("脚本捕获宿主错误后应返回成功: %v", err)
	}
	got := out.(map[string]any)
	if got["caught"] != true || got["message_hidden"] != true {
		t.Fatalf("宿主错误被脚本捕获后的结果异常: %#v", got)
	}
}

type errHost2 struct {
	getErr, setErr, logErr, tErr error
}

func (h *errHost2) OptionGet(ctx context.Context, slug, key string) (string, bool, error) {
	return "", false, h.getErr
}
func (h *errHost2) OptionSet(ctx context.Context, slug, key, value string) error { return h.setErr }
func (h *errHost2) Log(ctx context.Context, entry LogEntry) error                { return h.logErr }
func (h *errHost2) T(ctx context.Context, slug, key string, args ...string) (string, error) {
	return "", h.tErr
}
