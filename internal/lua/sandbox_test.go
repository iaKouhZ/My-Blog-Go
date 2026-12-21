package lua

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSandboxGlobalsAndLibraries(t *testing.T) {
	script := `
local forbidden = {"os", "io", "debug", "package", "require", "dofile", "loadfile",
  "module", "print", "_printregs", "newproxy", "coroutine", "channel"}
for _, name in ipairs(forbidden) do
  assert(_G[name] == nil, name .. " should be nil")
end
assert(type(blog) == "table", "blog table")
assert(type(blog.on) == "function" and type(blog.option_get) == "function"
  and type(blog.option_set) == "function" and type(blog.log) == "function"
  and type(blog.t) == "function", "blog host API functions")
assert(type(blog.util) == "table" and type(blog.util.html_escape) == "function"
  and type(blog.util.slug_valid) == "function" and type(blog.util.time_format) == "function",
  "blog.util functions")
for _, name in ipairs({"db", "http", "file", "sql", "auth", "session", "execute", "query"}) do
  assert(blog[name] == nil, "blog." .. name .. " must not exist")
end
assert(type(string.upper) == "function" and type(table.concat) == "function"
  and type(math.floor) == "function" and type(pcall) == "function", "safe libs")
assert(string.rep("ab", 3) == "ababab" and string.rep("a", 0) == "" and string.rep("a", -2) == "", "bounded string.rep basics")
assert(string.format("%s=%d %.2f", "n", 7, 1.5) == "n=7 1.50", "bounded string.format basics")

local function mustFail(fn)
  local ok = pcall(fn)
  return not ok
end
assert(mustFail(function() return os.execute("echo pwned") end), "os.execute")
assert(mustFail(function() return io.open("plugin.json") end), "io.open")
assert(mustFail(function() return require("string") end), "require")
assert(mustFail(function() return dofile("plugin.json") end), "dofile")
assert(mustFail(function() return loadfile("plugin.json") end), "loadfile")
assert(mustFail(function() return debug.getinfo(1) end), "debug")
assert(mustFail(function() return package.path end), "package")
assert(mustFail(function() return _printregs() end), "_printregs")
assert(mustFail(function() return blog.on("send_verify_code", function(ctx) return {} end) end), "sensitive hook")
assert(mustFail(function() return blog.on("admin_head", function(ctx) return {} end) end), "admin hook")
assert(mustFail(function() return blog.on("front_head", function(ctx) return {} end) end), "undeclared hook")
assert(mustFail(function() return blog.on("front_footer", blog.log) end), "Go function as callback")
assert(mustFail(function() return blog.on("front_footer", "not a function") end), "non-function callback")

blog.on("front_footer", function(ctx)
  assert(mustFail(function() blog.on("front_footer", function(c) return true end) end), "duplicate registration")
  return {
    upper = string.upper("ok"),
    joined = table.concat({"a", "b"}, "-"),
    floor = tostring(math.floor(3.9)),
    keep = ctx.keep,
  }
end)
`
	rt := loadSingleHook(t, "sandbox-basics", "front_footer", script, nil, Options{})
	if hooks := rt.RegisteredHooks(); len(hooks) != 1 || hooks[0] != "front_footer" {
		t.Fatalf("RegisteredHooks = %v", hooks)
	}
	out, err := rt.Invoke(context.Background(), "front_footer", map[string]any{"keep": "ctx-value"})
	if err != nil {
		t.Fatalf("Invoke 失败: %v", err)
	}
	got, ok := out.(map[string]any)
	if !ok {
		t.Fatalf("返回类型 = %T，期望 map[string]any", out)
	}
	if got["upper"] != "OK" || got["joined"] != "a-b" || got["floor"] != "3" || got["keep"] != "ctx-value" {
		t.Fatalf("Lua 标准库/上下文结果异常: %#v", got)
	}
}

func TestBuiltinStringMemoryGuards(t *testing.T) {
	script := `
local function fails(fn)
  local ok = pcall(fn)
  return not ok
end
assert(fails(function() return string.rep("a", 1000000000) end), "string.rep huge")
assert(fails(function() return string.rep(string.rep("a", 1024), 2000) end), "string.rep growth")
assert(fails(function() return string.format("%1000000000s", "x") end), "format width huge")
assert(fails(function() return string.format("%.1000000000f", 1.0) end), "format precision huge")
assert(fails(function() return string.format("%*s", 1000000000, "x") end), "dynamic width")
assert(fails(function() return string.format("%.*f", 1000000000, 1.0) end), "dynamic precision")
assert(string.rep("ab", 3) == "ababab", "normal rep")
assert(string.format("%s/%d/%x", "x", 7, 255) == "x/7/ff", "normal format")
assert(string.format("%%") == "%", "escaped percent")
assert(string.format("%5s", "x") == "    x", "width")
assert(#string.rep("a", 1048576) == 1048576, "rep at limit")
blog.on("front_footer", function(ctx) return { ok = true } end)
`
	rt := loadSingleHook(t, "memory-guard", "front_footer", script, nil, Options{Timeout: MaxTimeout, InstructionLimit: 1_000_000})
	out, err := rt.Invoke(context.Background(), "front_footer", nil)
	if err != nil {
		t.Fatalf("内存保护测试脚本失败: %v", err)
	}
	if out.(map[string]any)["ok"] != true {
		t.Fatalf("返回异常: %#v", out)
	}
}

func TestInstructionLimitStopsInfiniteLoop(t *testing.T) {
	cases := []struct {
		name   string
		script string
		opts   Options
	}{
		{
			name:   "direct busy loop",
			script: `blog.on("comment_pre_save", function(ctx) while true do end return {allow = true} end)`,
			opts:   Options{Timeout: MaxTimeout, InstructionLimit: 50_000},
		},
		{
			name: "pcall cannot swallow budget error forever",
			script: `
blog.on("comment_pre_save", function(ctx)
  while true do
    pcall(function() while true do end end)
  end
end)`,
			opts: Options{Timeout: MaxTimeout, InstructionLimit: 20_000},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := loadSingleHook(t, "busy-loop", "comment_pre_save", tc.script, nil, tc.opts)
			start := time.Now()
			_, err := rt.Invoke(context.Background(), "comment_pre_save", nil)
			elapsed := time.Since(start)
			le := requireLuaError(t, err, CodeInstructionLimit)
			if !errors.Is(err, ErrInstructionLimit) {
				t.Fatalf("errors.Is(err, ErrInstructionLimit) 为 false: %v", err)
			}
			if le.Message == "" || strings.Contains(le.Error(), "context deadline") {
				t.Fatalf("应报告指令上限而非超时: %v", err)
			}
			if elapsed > 2*time.Second {
				t.Fatalf("指令上限未及时生效: %v", elapsed)
			}
			requireNoPathLeak(t, err)
		})
	}
}

func TestInstructionBudgetAllowsBoundedWork(t *testing.T) {
	script := `
blog.on("front_footer", function(ctx)
  local sum = 0
  for i = 1, 1000 do sum = sum + i end
  return { sum = tostring(sum) }
end)`
	rt := loadSingleHook(t, "bounded", "front_footer", script, nil, Options{InstructionLimit: 100_000})
	out, err := rt.Invoke(context.Background(), "front_footer", nil)
	if err != nil {
		t.Fatalf("Invoke 失败: %v", err)
	}
	if got := out.(map[string]any)["sum"]; got != "500500" {
		t.Fatalf("sum = %v", got)
	}
}

func TestBusyLoopWallClockTimeout(t *testing.T) {
	script := `blog.on("front_footer", function(ctx) while true do end end)`
	rt := loadSingleHook(t, "timeout-loop", "front_footer", script, nil, Options{
		Timeout:          30 * time.Millisecond,
		InstructionLimit: MaxInstructionLimit,
	})
	start := time.Now()
	_, err := rt.Invoke(context.Background(), "front_footer", nil)
	elapsed := time.Since(start)
	requireLuaError(t, err, CodeTimeout)
	if !errors.Is(err, ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("超时错误哨兵匹配失败: %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("忙循环超时未及时生效: %v", elapsed)
	}
	requireNoPathLeak(t, err)
}

func TestCallerContextDeadlineAndCancel(t *testing.T) {
	script := `blog.on("front_footer", function(ctx) while true do end end)`
	rt := loadSingleHook(t, "caller-deadline", "front_footer", script, nil, Options{
		Timeout:          MaxTimeout,
		InstructionLimit: MaxInstructionLimit,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := rt.Invoke(ctx, "front_footer", nil)
	requireLuaError(t, err, CodeTimeout)
	if !errors.Is(err, ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("调用方期限未生效: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("调用方期限未及时生效: %v", elapsed)
	}

	canceled, stop := context.WithCancel(context.Background())
	stop()
	_, err = rt.Invoke(canceled, "front_footer", nil)
	requireLuaError(t, err, CodeCanceled)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrCanceled) {
		t.Fatalf("已取消上下文分类错误: %v", err)
	}
}

// blockingHost 的 OptionGet 尊重 ctx，其他方法正常返回。
type blockingHost struct {
	done chan struct{}
}

func (h *blockingHost) OptionGet(ctx context.Context, slug, key string) (string, bool, error) {
	<-ctx.Done()
	return "", false, ctx.Err()
}
func (h *blockingHost) OptionSet(ctx context.Context, slug, key, value string) error { return nil }
func (h *blockingHost) Log(ctx context.Context, entry LogEntry) error                { return nil }
func (h *blockingHost) T(ctx context.Context, slug, key string, args ...string) (string, error) {
	return key, nil
}

func TestHostCallbackHonorsContextTimeout(t *testing.T) {
	script := `
blog.on("front_footer", function(ctx)
  local value = blog.option_get("slow")
  return { value = value }
end)`
	rt := loadSingleHook(t, "host-timeout", "front_footer", script, &blockingHost{done: make(chan struct{})}, Options{
		Timeout:          30 * time.Millisecond,
		InstructionLimit: MaxInstructionLimit,
	})
	start := time.Now()
	_, err := rt.Invoke(context.Background(), "front_footer", nil)
	requireLuaError(t, err, CodeTimeout)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("宿主回调超时未及时生效: %v", elapsed)
	}
}

// slowHost 的 OptionGet 故意忽略 ctx，用来验证运行时的外层严格计时。
type slowHost struct {
	delay time.Duration
	done  chan struct{}
}

func (h *slowHost) OptionGet(ctx context.Context, slug, key string) (string, bool, error) {
	time.Sleep(h.delay)
	close(h.done)
	return "late-value", true, nil
}
func (h *slowHost) OptionSet(ctx context.Context, slug, key, value string) error { return nil }
func (h *slowHost) Log(ctx context.Context, entry LogEntry) error                { return nil }
func (h *slowHost) T(ctx context.Context, slug, key string, args ...string) (string, error) {
	return key, nil
}

func TestHostCallbackIgnoringContextStillTimesOutAndRuntimeSurvives(t *testing.T) {
	script := `
blog.on("front_footer", function(ctx)
  local value = blog.option_get("slow")
  return { value = value }
end)
blog.on("post_content", function(ctx)
  return "still-alive"
end)`
	dir := writePlugin(t, t.TempDir(), "plugin",
		manifestFor("slow-host", "front_footer", "post_content"), script)
	host := &slowHost{delay: 300 * time.Millisecond, done: make(chan struct{})}
	rt := loadTestPlugin(t, dir, host, Options{Timeout: 25 * time.Millisecond, InstructionLimit: MaxInstructionLimit})

	start := time.Now()
	_, err := rt.Invoke(context.Background(), "front_footer", nil)
	elapsed := time.Since(start)
	requireLuaError(t, err, CodeTimeout)
	if elapsed > 200*time.Millisecond {
		t.Fatalf("忽略 ctx 的宿主回调未被严格计时: %v", elapsed)
	}
	requireNoPathLeak(t, err)

	out, err := rt.Invoke(context.Background(), "post_content", nil)
	if err != nil {
		t.Fatalf("超时后运行时不可用: %v", err)
	}
	if out != "still-alive" {
		t.Fatalf("超时后返回 = %#v", out)
	}
	<-host.done // 等晚到的宿主 goroutine 收尾，避免跨测试残留。
}

func TestWaitingForBusyRuntimeRespectsCallerContext(t *testing.T) {
	script := `
blog.on("front_footer", function(ctx)
  local value = blog.option_get("slow")
  return { value = value }
end)`
	rt := loadSingleHook(t, "host-timeout", "front_footer", script, &blockingHost{}, Options{
		Timeout:          MaxTimeout,
		InstructionLimit: MaxInstructionLimit,
	})
	firstDone := make(chan error, 1)
	go func() {
		_, err := rt.Invoke(context.Background(), "front_footer", nil)
		firstDone <- err
	}()
	// 给第一个调用一点时间先拿到信号量并进入宿主回调。
	time.Sleep(20 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := rt.Invoke(ctx, "front_footer", nil)
	elapsed := time.Since(start)
	requireLuaError(t, err, CodeTimeout)
	if elapsed > 150*time.Millisecond {
		t.Fatalf("等待串行运行时未响应调用方期限: %v", elapsed)
	}
	select {
	case firstErr := <-firstDone:
		requireLuaError(t, firstErr, CodeTimeout)
	case <-time.After(2 * time.Second):
		t.Fatal("第一个 Invoke 未在运行时超时内结束")
	}
}

func TestDeepRecursionReturnsRuntimeError(t *testing.T) {
	script := `
local function recurse(n)
  local value = recurse(n + 1)
  return value + 1
end
blog.on("comment_pre_save", function(ctx)
  return { allow = recurse(1) }
end)`
	rt := loadSingleHook(t, "deep-recursion", "comment_pre_save", script, nil, Options{Timeout: MaxTimeout})
	start := time.Now()
	_, err := rt.Invoke(context.Background(), "comment_pre_save", nil)
	if err == nil {
		t.Fatal("深递归应返回错误")
	}
	var le *Error
	if !errors.As(err, &le) {
		t.Fatalf("期望 *lua.Error: %v", err)
	}
	if le.Code != CodeRuntime && le.Code != CodeInstructionLimit {
		t.Fatalf("深递归错误码 = %s: %v", le.Code, err)
	}
	requireNoPathLeak(t, err)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("深递归未及时结束: %v", elapsed)
	}
}

type panicHost struct {
	secret string
}

func (h *panicHost) OptionGet(ctx context.Context, slug, key string) (string, bool, error) {
	panic(h.secret)
}
func (h *panicHost) OptionSet(ctx context.Context, slug, key, value string) error { return nil }
func (h *panicHost) Log(ctx context.Context, entry LogEntry) error                { return nil }
func (h *panicHost) T(ctx context.Context, slug, key string, args ...string) (string, error) {
	return key, nil
}

func TestHostPanicRecoveredAsStructuredError(t *testing.T) {
	const secret = "host-panic-secret-token"
	script := `
blog.on("front_footer", function(ctx)
  local v = blog.option_get("k")
  return { v = v }
end)
blog.on("post_content", function(ctx) return "alive-after-panic" end)`
	dir := writePlugin(t, t.TempDir(), "plugin",
		manifestFor("panic-host", "front_footer", "post_content"), script)
	rt := loadTestPlugin(t, dir, &panicHost{secret: secret}, Options{})

	_, err := rt.Invoke(context.Background(), "front_footer", nil)
	le := requireLuaError(t, err, CodeHost)
	if !errors.Is(err, ErrHost) {
		t.Fatalf("errors.Is(err, ErrHost) 为 false: %v", err)
	}
	if strings.Contains(le.Error(), secret) {
		t.Fatalf("宿主 panic 细节泄露到对外错误: %v", le.Error())
	}
	if le.Cause == nil || !strings.Contains(le.Cause.Error(), "panicked") {
		t.Fatalf("内部 Cause 应保留 panic 信息供日志记录: %v", le.Cause)
	}
	out, err := rt.Invoke(context.Background(), "post_content", nil)
	if err != nil || out != "alive-after-panic" {
		t.Fatalf("panic 恢复后运行时不可用: out=%v err=%v", out, err)
	}
}

func TestPluginsAreIsolated(t *testing.T) {
	alphaScript := `
shared = "alpha"
math.floor = function() return 42 end
local counter = 0
blog.on("front_footer", function(ctx)
  counter = counter + 1
  return { who = shared, floor = tostring(math.floor(1.5)), count = tostring(counter) }
end)`
	betaScript := `
assert(shared == nil, "global leaked between plugins")
assert(tostring(math.floor(1.5)) == "1", "math library mutated in another plugin")
shared = "beta"
local counter = 0
blog.on("front_footer", function(ctx)
  counter = counter + 1
  return { who = shared, floor = tostring(math.floor(1.5)), count = tostring(counter) }
end)`
	host := newMemHost()
	root := t.TempDir()
	alpha := loadTestPlugin(t, writePlugin(t, root, "alpha", manifestFor("alpha", "front_footer"), alphaScript), host, Options{})
	beta := loadTestPlugin(t, writePlugin(t, root, "beta", manifestFor("beta", "front_footer"), betaScript), host, Options{})
	if alpha.l == beta.l {
		t.Fatal("两个插件不应共享 LState")
	}

	invoke := func(rt *Runtime) map[string]any {
		t.Helper()
		out, err := rt.Invoke(context.Background(), "front_footer", nil)
		if err != nil {
			t.Fatalf("Invoke 失败: %v", err)
		}
		return out.(map[string]any)
	}
	a1, a2 := invoke(alpha), invoke(alpha)
	b1, b2 := invoke(beta), invoke(beta)
	if a1["who"] != "alpha" || a1["floor"] != "42" || a1["count"] != "1" ||
		a2["count"] != "2" || a2["who"] != "alpha" {
		t.Fatalf("alpha 状态异常: %#v %#v", a1, a2)
	}
	if b1["who"] != "beta" || b1["floor"] != "1" || b1["count"] != "1" ||
		b2["count"] != "2" || b2["who"] != "beta" {
		t.Fatalf("beta 状态异常: %#v %#v", b1, b2)
	}
}

func TestConcurrentInvokeAndClose(t *testing.T) {
	script := `
local counter = 0
blog.on("front_footer", function(ctx)
  counter = counter + 1
  return { count = tostring(counter) }
end)`
	rt := loadSingleHook(t, "concurrent", "front_footer", script, nil, Options{})
	const workers = 6
	const iterations = 5
	var wg sync.WaitGroup
	results := make(chan string, workers*iterations)
	errs := make(chan error, workers*iterations)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				out, err := rt.Invoke(context.Background(), "front_footer", nil)
				if err != nil {
					errs <- err
					continue
				}
				m, ok := out.(map[string]any)
				if !ok {
					errs <- fmt.Errorf("返回类型异常: %T", out)
					continue
				}
				s, _ := m["count"].(string)
				results <- s
			}
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		t.Fatalf("并发 Invoke 失败: %v", err)
	}
	seen := make(map[string]int)
	for s := range results {
		seen[s]++
	}
	if len(seen) != workers*iterations {
		t.Fatalf("并发调用未串行化或计数丢失: %v", seen)
	}
	for i := 1; i <= workers*iterations; i++ {
		if seen[fmt.Sprintf("%d", i)] != 1 {
			t.Fatalf("计数 %d 出现次数异常: %v", i, seen)
		}
	}
	if hooks := rt.RegisteredHooks(); len(hooks) != 1 || hooks[0] != "front_footer" {
		t.Fatalf("RegisteredHooks = %v", hooks)
	}
	rt.Close()
	_, err := rt.Invoke(context.Background(), "front_footer", nil)
	if !errors.Is(err, ErrClosed) {
		t.Fatalf("关闭后应返回 ErrClosed: %v", err)
	}
	rt.Close() // 重复关闭安全
}

func TestErrorSanitizationAndClassification(t *testing.T) {
	t.Run("lua error message is single line without traceback or paths", func(t *testing.T) {
		rt := loadSingleHook(t, "err-msg", "front_footer",
			`blog.on("front_footer", function(ctx) error("boom-token") end)`, nil, Options{})
		_, err := rt.Invoke(context.Background(), "front_footer", nil)
		le := requireLuaError(t, err, CodeRuntime)
		if !errors.Is(err, ErrRuntime) {
			t.Fatalf("errors.Is(ErrRuntime) 为 false: %v", err)
		}
		if !strings.Contains(le.Message, "boom-token") {
			t.Fatalf("消息应保留插件自述的错误: %q", le.Message)
		}
		requireNoPathLeak(t, err, "main.lua")
	})
	t.Run("non-string lua error object does not leak pointer", func(t *testing.T) {
		rt := loadSingleHook(t, "err-obj", "front_footer",
			`blog.on("front_footer", function(ctx) error({ secret = "obj-secret-token" }) end)`, nil, Options{})
		_, err := rt.Invoke(context.Background(), "front_footer", nil)
		le := requireLuaError(t, err, CodeRuntime)
		if strings.Contains(le.Error(), "obj-secret-token") || strings.Contains(le.Error(), "table:") || strings.Contains(le.Error(), "0x") {
			t.Fatalf("非字符串 Lua 错误不应暴露对象内容/地址: %v", err)
		}
	})
	t.Run("syntax error is sanitized", func(t *testing.T) {
		root := t.TempDir()
		dir := writePlugin(t, root, "broken", manifestFor("broken", "front_footer"), "blog.on(\"front_footer\", function(ctx)\n")
		_, err := LoadPlugin(context.Background(), dir, nil, Options{})
		le := requireLuaError(t, err, CodeSyntax)
		if !errors.Is(err, ErrSyntax) {
			t.Fatalf("errors.Is(ErrSyntax) 为 false: %v", err)
		}
		requireNoPathLeak(t, err, root, "main.lua", "plugin.json")
		if le.Slug != "broken" {
			t.Fatalf("Slug = %q", le.Slug)
		}
	})
	t.Run("host error details stay in Cause only", func(t *testing.T) {
		host := &errHost{getErr: errors.New("SELECT secret-token FROM users at C:\\secret\\path")}
		rt := loadSingleHook(t, "host-err", "front_footer",
			`blog.on("front_footer", function(ctx) return { v = blog.option_get("k") } end)`, host, Options{})
		_, err := rt.Invoke(context.Background(), "front_footer", nil)
		le := requireLuaError(t, err, CodeHost)
		if strings.Contains(le.Error(), "secret-token") || strings.Contains(le.Error(), "SELECT") || strings.Contains(le.Error(), "C:\\") {
			t.Fatalf("宿主错误细节泄露到对外错误: %v", le.Error())
		}
		if le.Cause == nil || !strings.Contains(le.Cause.Error(), "secret-token") {
			t.Fatalf("Cause 应保留宿主错误供内部日志使用: %v", le.Cause)
		}
	})
	t.Run("hook not declared and not registered", func(t *testing.T) {
		dir := writePlugin(t, t.TempDir(), "plugin",
			manifestFor("hook-check", "front_footer", "post_content"),
			`blog.on("front_footer", function(ctx) return { ok = true } end)`)
		rt := loadTestPlugin(t, dir, nil, Options{})
		_, err := rt.Invoke(context.Background(), "post_content", nil)
		if !errors.Is(err, ErrHookNotRegistered) {
			t.Fatalf("未注册回调应返回 ErrHookNotRegistered: %v", err)
		}
		requireLuaError(t, err, CodeHookNotRegistered)
		_, err = rt.Invoke(context.Background(), "admin_head", nil)
		if !errors.Is(err, ErrNotAllowed) {
			t.Fatalf("未声明/敏感钩子应返回 ErrNotAllowed: %v", err)
		}
		requireLuaError(t, err, CodeNotAllowed)
		_, err = rt.Invoke(context.Background(), "Bad Hook!", nil)
		requireLuaError(t, err, CodeNotAllowed)
		requireNoPathLeak(t, err)
	})
}

type errHost struct {
	getErr error
}

func (h *errHost) OptionGet(ctx context.Context, slug, key string) (string, bool, error) {
	return "", false, h.getErr
}
func (h *errHost) OptionSet(ctx context.Context, slug, key, value string) error { return nil }
func (h *errHost) Log(ctx context.Context, entry LogEntry) error                { return nil }
func (h *errHost) T(ctx context.Context, slug, key string, args ...string) (string, error) {
	return key, nil
}
