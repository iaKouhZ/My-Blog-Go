// Package lua 为 L2 插件提供受限的 gopher-lua 沙箱运行时。
//
// 每个插件持有独立的 lua.LState，仅打开 base/string/table/math 库，并移除 dofile、
// loadfile、require、module、print、_printregs、newproxy 等入口；os/io/debug/package
// 等库从不加载且显式置为 nil。插件只能通过固定白名单宿主 API 与内核交互：
// blog.on/log/option_get/option_set/t 与 blog.util.html_escape/slug_valid/time_format。
// 无数据库、HTTP、文件、进程、认证或会话接口。每次 Load/Invoke 受墙钟超时与指令
// 预算约束；Lua 错误与 panic 被转为结构化 *Error，不向调用方暴露 traceback 或路径。
package lua

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	glua "github.com/yuin/gopher-lua"
)

// hostErrMarker 是宿主 API 失败时抛给 Lua 的占位错误文本；真实原因保存在 Runtime.hostErr，
// 不会把宿主错误的 SQL/路径等细节带入脚本或对外错误消息。
const hostErrMarker = "__blog_host_error__"

// Host 是内核注入给 L2 运行时的唯一能力面。实现必须：
//   - 以传入的 slug 为归属（不得让插件读写其他插件的数据）；
//   - 尊重 ctx 的取消与期限（本运行时会严格计时，但忽略 ctx 的回调可能泄漏 goroutine）；
//   - 对 Log 的 Detail 做脱敏（正文快照等既有审计规则由应用层负责）；
//   - 保证并发安全（同一插件的多次 Invoke 被串行化，但不同插件/其他请求可能并发调用宿主）。
type Host interface {
	// OptionGet 读取当前插件作用域下的选项；found=false 在 Lua 中表现为 nil。
	OptionGet(ctx context.Context, slug, key string) (value string, found bool, err error)
	// OptionSet 写入当前插件作用域下的选项。
	OptionSet(ctx context.Context, slug, key, value string) error
	// Log 接受插件审计日志（detail 由内核脱敏后落库）。
	Log(ctx context.Context, entry LogEntry) error
	// T 返回当前插件作用域下的翻译文本；缺省回退策略由应用层决定。
	T(ctx context.Context, slug, key string, args ...string) (string, error)
}

// LogEntry 是 blog.log(action, result, detail) 传给应用的参数。
type LogEntry struct {
	Slug   string
	Action string
	Result string
	Detail string
}

// Runtime 是一个已加载 Lua 插件的独立运行时（独立 LState、独立回调表）。
//
// 同一 Runtime 上的 Invoke 通过容量为 1 的信号量串行执行，可被多个 goroutine 并发调用；
// 不同 Runtime 之间没有共享 Lua 状态。回调内可以继续调用 blog.on 注册尚未注册的清单内钩子，
// 但只影响后续 Invoke，不影响正在进行的调用。
type Runtime struct {
	slug          string
	manifest      Manifest
	declaredHooks map[string]struct{}
	host          Host
	timeout       time.Duration
	instructions  int64

	// sem 串行化对 LState、callbacks、callCtx、hostErr 的访问；容量 1。
	sem       chan struct{}
	l         *glua.LState
	closed    bool
	callbacks map[string]*glua.LFunction

	// 以下字段仅在持有 sem 期间读写，供宿主 API 闭包访问。
	callCtx context.Context
	hostErr error
}

// LoadPlugin 读取 dir/plugin.json 与 dir/main.lua，创建独立沙箱并执行 main.lua。
//
// host 可以为 nil（此时 option/log/t 调用返回结构化宿主错误，仅 util/on 可用）。
// opts 零值即默认限额。返回错误均为 *Error；失败时内部 LState 已关闭。
func LoadPlugin(ctx context.Context, dir string, host Host, opts Options) (rt *Runtime, err error) {
	return loadPlugin(ctx, dir, host, opts, false)
}

// LoadPluginBound 与 LoadPlugin 相同，但还要求 plugin.json 声明的 slug 与插件目录名一致。
// 内核加载 plugins/<slug> 时必须使用本入口，防止目录与清单身份混淆。
func LoadPluginBound(ctx context.Context, dir string, host Host, opts Options) (rt *Runtime, err error) {
	return loadPlugin(ctx, dir, host, opts, true)
}

func loadPlugin(ctx context.Context, dir string, host Host, opts Options, requireDirSlug bool) (rt *Runtime, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cerr := ctx.Err(); cerr != nil {
		return nil, ctxError("", "", cerr)
	}
	m, mErr := loadManifest(dir)
	if mErr != nil {
		return nil, mErr
	}
	if requireDirSlug && m.Slug != filepath.Base(filepath.Clean(dir)) {
		return nil, newErr(CodeManifest, m.Slug, "", "插件清单 slug 与目录名不一致", nil)
	}
	src, readErr := readRegularFile(dir, "main.lua", MaxScriptBytes)
	if readErr != nil {
		return nil, newErr(CodeScript, m.Slug, "", "无法读取 main.lua", readErr)
	}
	lim := opts.normalize()
	r := &Runtime{
		slug:          m.Slug,
		manifest:      m.clone(),
		declaredHooks: m.hookSet(),
		host:          host,
		timeout:       lim.timeout,
		instructions:  lim.instructions,
		sem:           make(chan struct{}, 1),
		callbacks:     make(map[string]*glua.LFunction, len(m.Hooks)),
	}
	L, sandboxErr := newSandboxState()
	if sandboxErr != nil {
		return nil, newErr(CodeInternal, m.Slug, "", "初始化 Lua 沙箱失败", sandboxErr)
	}
	r.l = L
	defer func() {
		if p := recover(); p != nil {
			r.closeStateLocked()
			rt = nil
			err = newErr(CodeInternal, m.Slug, "", "插件加载内部错误", fmt.Errorf("panic: %v", p))
		}
	}()

	r.installAPI()
	fn, synErr := L.Load(bytes.NewReader(src), "main.lua")
	if synErr != nil {
		r.closeStateLocked()
		return nil, newErr(CodeSyntax, m.Slug, "", sanitizeLuaError(synErr), nil)
	}
	if cerr := ctx.Err(); cerr != nil {
		r.closeStateLocked()
		return nil, ctxError(m.Slug, "", cerr)
	}
	if aerr := r.acquire(ctx); aerr != nil {
		r.closeStateLocked()
		return nil, ctxError(m.Slug, "", aerr)
	}
	defer r.release()
	if _, execErr := r.exec(ctx, "", fn, nil, 0); execErr != nil {
		r.closeStateLocked()
		return nil, execErr
	}
	return r, nil
}

// newSandboxState 创建只含 base/string/table/math 的 LState。
func newSandboxState() (L *glua.LState, err error) {
	defer func() {
		if p := recover(); p != nil {
			if L != nil {
				func() { defer func() { recover() }(); L.Close() }()
			}
			L = nil
			err = fmt.Errorf("sandbox init panic: %v", p)
		}
	}()

	L = glua.NewState(glua.Options{
		CallStackSize:       sandboxCallStackSize,
		RegistrySize:        sandboxRegistrySize,
		RegistryMaxSize:     sandboxRegistryMaxSize,
		RegistryGrowStep:    sandboxRegistryGrow,
		SkipOpenLibs:        true,
		IncludeGoStackTrace: false,
		MinimizeStackMemory: true,
	})
	for _, open := range []func(*glua.LState) int{glua.OpenBase, glua.OpenString, glua.OpenTable, glua.OpenMath} {
		open(L)
		L.SetTop(0)
	}
	// gopher-lua v1.1.1 的 OpenBase 自带文件加载、模块加载、stdout 输出与隐藏的寄存器打印函数；
	// 这里逐一抹除。未加载的库也显式置 nil，避免未来误开库时静默暴露。
	forbidden := []string{
		"dofile", "loadfile", "require", "module", "print", "_printregs", "newproxy",
		"package", "io", "os", "debug", "coroutine", "channel",
	}
	for _, name := range forbidden {
		L.SetGlobal(name, glua.LNil)
	}
	// 防御性复查：清理后任何禁用入口仍存在都拒绝启动沙箱。
	for _, name := range forbidden {
		if L.GetGlobal(name) != glua.LNil {
			func() { defer func() { recover() }(); L.Close() }()
			L = nil
			return nil, fmt.Errorf("sandbox global %q is still present", name)
		}
	}
	if err := installBoundedStringBuiltins(L); err != nil {
		func() { defer func() { recover() }(); L.Close() }()
		L = nil
		return nil, err
	}
	return L, nil
}

// installAPI 安装 blog 宿主 API 表（仅闭包形式的 Go 函数，不暴露 Go 指针/userdata）。
func (r *Runtime) installAPI() {
	L := r.l
	util := L.NewTable()
	L.SetFuncs(util, map[string]glua.LGFunction{
		"html_escape": r.luaHTMLEscape,
		"slug_valid":  r.luaSlugValid,
		"time_format": r.luaTimeFormat,
	})
	blog := L.NewTable()
	L.SetFuncs(blog, map[string]glua.LGFunction{
		"on":         r.luaOn,
		"log":        r.luaLog,
		"option_get": r.luaOptionGet,
		"option_set": r.luaOptionSet,
		"t":          r.luaT,
	})
	blog.RawSetString("util", util)
	L.SetGlobal("blog", blog)
}

// Slug 返回插件清单声明的 slug。
func (r *Runtime) Slug() string {
	if r == nil {
		return ""
	}
	return r.slug
}

// Manifest 返回插件清单的深拷贝副本，调用方修改副本不影响运行时。
func (r *Runtime) Manifest() Manifest {
	if r == nil {
		return Manifest{}
	}
	return r.manifest.clone()
}

// RegisteredHooks 返回 main.lua 已通过 blog.on 成功注册回调的钩子（按清单声明顺序）。
// 应用可据此只为实际存在的回调向事件总线注册适配器。
func (r *Runtime) RegisteredHooks() []string {
	if r == nil || r.sem == nil {
		return nil
	}
	r.sem <- struct{}{}
	defer r.release()
	out := make([]string, 0, len(r.callbacks))
	for _, h := range r.manifest.Hooks {
		if r.callbacks[h] != nil {
			out = append(out, h)
		}
	}
	return out
}

// Close 关闭运行时并释放 LState。已开始的 Invoke 会先完成，后续 Invoke 返回 CodeClosed；
// 重复调用是安全的。关闭后回调函数不再可执行。
func (r *Runtime) Close() {
	if r == nil || r.sem == nil {
		return
	}
	r.sem <- struct{}{}
	defer r.release()
	r.closeStateLocked()
}

// closeStateLocked 要求调用方持有 sem（或运行时尚未发布）。
func (r *Runtime) closeStateLocked() {
	if r == nil || r.closed {
		return
	}
	r.closed = true
	if r.l != nil {
		// Close 只释放 Go 侧栈/资源；即便处于异常路径也必须保证不会再次 panic。
		func() {
			defer func() { recover() }()
			r.l.Close()
		}()
	}
}

func (r *Runtime) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case r.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *Runtime) release() { <-r.sem }

// Invoke 以复制的上下文表调用 hook 对应的 Lua 回调。
//
// 仅接受清单声明的钩子；钩子已声明但 main.lua 未注册回调时返回 CodeHookNotRegistered。
// 成功时返回 nil/bool/string/map[string]any/[]any 组成的独立 Go 值。上下文表按值深拷贝，
// 脚本修改它不会影响调用方；Lua 返回的表也会被重新构造成 Go 结构。
// 同一 Runtime 的 Invoke 串行执行；等待信号量期间响应调用方 ctx 的取消/期限。
func (r *Runtime) Invoke(ctx context.Context, hook string, ctxTable map[string]any) (out any, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if r == nil {
		return nil, newErr(CodeClosed, "", hook, "插件运行时为空", ErrClosed)
	}
	if r.sem == nil || r.l == nil {
		return nil, newErr(CodeClosed, r.slug, hook, "插件运行时未初始化", ErrClosed)
	}
	hookName := safeHookName(hook)
	if hookName == "" {
		return nil, newErr(CodeNotAllowed, r.slug, "", "钩子名非法或不在插件清单中", nil)
	}
	if _, ok := r.declaredHooks[hook]; !ok {
		return nil, newErr(CodeNotAllowed, r.slug, hook, "钩子不在插件清单中", nil)
	}
	if aerr := r.acquire(ctx); aerr != nil {
		return nil, ctxError(r.slug, hook, aerr)
	}
	defer r.release()
	if r.closed {
		return nil, newErr(CodeClosed, r.slug, hook, "插件运行时已关闭", ErrClosed)
	}
	fn := r.callbacks[hook]
	if fn == nil {
		return nil, newErr(CodeHookNotRegistered, r.slug, hook, "钩子未注册回调", ErrHookNotRegistered)
	}
	defer func() {
		if p := recover(); p != nil {
			r.closeStateLocked()
			out = nil
			err = newErr(CodeInternal, r.slug, hook, "插件运行时内部错误", fmt.Errorf("panic: %v", p))
		}
	}()

	L := r.l
	L.SetTop(0)
	ctxValue, convErr := goToLua(L, map[string]any(ctxTable), 0, &valueCounter{})
	if convErr != nil {
		L.SetTop(0)
		return nil, newErr(CodeInvalidArgument, r.slug, hook, "上下文表无法转换为 Lua: "+convErr.Error(), convErr)
	}
	if ctxValue == glua.LNil {
		ctxValue = L.NewTable()
	}
	val, execErr := r.exec(ctx, hook, fn, []glua.LValue{ctxValue}, 1)
	if execErr != nil {
		return nil, execErr
	}
	return val, nil
}

// exec 要求在持有 sem 的前提下调用；负责设置超时、指令预算、错误分类与状态清理。
func (r *Runtime) exec(parent context.Context, hook string, fn *glua.LFunction, args []glua.LValue, nret int) (out any, retErr *Error) {
	callCtx, cancel := context.WithTimeout(parent, r.timeout)
	defer cancel()
	budget := newBudgetContext(callCtx, r.instructions)
	L := r.l

	r.callCtx = callCtx
	r.hostErr = nil
	cleanup := func() {
		L.RemoveContext()
		L.SetTop(0)
		r.callCtx = nil
		r.hostErr = nil
	}
	defer func() {
		if p := recover(); p != nil {
			// 清理本身若再 panic 也不能逃逸；随后关闭已可能不一致的 LState。
			func() {
				defer func() { recover() }()
				cleanup()
			}()
			r.closeStateLocked()
			out = nil
			retErr = newErr(CodeInternal, r.slug, hook, "插件运行时内部错误", fmt.Errorf("panic: %v", p))
			return
		}
		cleanup()
	}()

	L.SetTop(0)
	L.SetContext(budget)
	callErr := L.CallByParam(glua.P{Fn: fn, NRet: nret, Protect: true}, args...)
	if callErr != nil {
		return nil, r.classify(callCtx, budget, hook, callErr)
	}
	if budget.exceeded.Load() || callCtx.Err() != nil {
		return nil, r.classify(callCtx, budget, hook, nil)
	}
	if nret == 0 {
		return nil, nil
	}
	val, convErr := newReturnCounter().toGo(L.Get(-1), 0)
	if convErr != nil {
		return nil, newErr(CodeInvalidReturn, r.slug, hook, convErr.Error(), convErr)
	}
	return val, nil
}

func (r *Runtime) classify(callCtx context.Context, budget *budgetContext, hook string, pcErr error) *Error {
	switch {
	case budget != nil && budget.exceeded.Load():
		return newErr(CodeInstructionLimit, r.slug, hook, "插件执行超过指令上限", ErrInstructionLimit)
	case callCtx.Err() != nil:
		return ctxError(r.slug, hook, callCtx.Err())
	case pcErr != nil:
		if r.hostErr != nil && strings.Contains(luaErrorMessage(pcErr), hostErrMarker) {
			return newErr(CodeHost, r.slug, hook, "宿主 API 调用失败", r.hostErr)
		}
		return newErr(CodeRuntime, r.slug, hook, sanitizeLuaError(pcErr), nil)
	default:
		return newErr(CodeInternal, r.slug, hook, "插件执行失败", nil)
	}
}

// 以下辅助供 hostapi.go 使用；放在 runtime.go 便于集中查看执行状态约束。

func (r *Runtime) raiseHostError(L *glua.LState, err error) {
	r.hostErr = err
	L.RaiseError(hostErrMarker)
}

func luaStringArg(L *glua.LState, idx int, name string) string {
	lv := L.Get(idx)
	if s, ok := lv.(glua.LString); ok && lv.Type() == glua.LTString {
		return string(s)
	}
	L.ArgError(idx, name+" must be a string")
	return ""
}
