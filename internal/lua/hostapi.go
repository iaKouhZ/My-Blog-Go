package lua

import (
	"context"
	"errors"
	"fmt"
	"html"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	glua "github.com/yuin/gopher-lua"
)

var errHostUnavailable = errors.New("host API not configured")

// luaOn 实现 blog.on(hook, fn)：只允许清单声明的 L2 白名单钩子，每个钩子只能注册一个
// 真正的 Lua 闭包（拒绝把 Go 函数/C 闭包当回调）；注册在加载期或回调内均可。
func (r *Runtime) luaOn(L *glua.LState) int {
	hook := luaStringArg(L, 1, "hook")
	if _, ok := l2AllowedHooks[hook]; !ok {
		L.RaiseError("blog.on: hook is not allowed")
		return 0
	}
	if _, ok := r.declaredHooks[hook]; !ok {
		L.RaiseError("blog.on: hook is not declared in plugin.json")
		return 0
	}
	fn, ok := L.Get(2).(*glua.LFunction)
	if !ok || fn.IsG {
		L.ArgError(2, "callback must be a Lua function")
		return 0
	}
	if r.callbacks[hook] != nil {
		L.RaiseError("blog.on: hook already registered")
		return 0
	}
	r.callbacks[hook] = fn
	return 0
}

// luaOptionGet 实现 blog.option_get(key)，slug 由运行时固定注入，脚本无法指定其他归属。
func (r *Runtime) luaOptionGet(L *glua.LState) int {
	r.hostErr = nil
	key := luaStringArg(L, 1, "key")
	if !optionKeyRegexp.MatchString(key) {
		L.ArgError(1, "invalid option key")
		return 0
	}
	if r.host == nil {
		r.raiseHostError(L, errHostUnavailable)
		return 0
	}
	type optionResult struct {
		value string
		found bool
	}
	res, err := callHost(r.callCtx, func(ctx context.Context) (optionResult, error) {
		value, found, gerr := r.host.OptionGet(ctx, r.slug, key)
		return optionResult{value: value, found: found}, gerr
	})
	if err != nil {
		r.raiseHostError(L, err)
		return 0
	}
	if !res.found {
		L.Push(glua.LNil)
		return 1
	}
	if !utf8.ValidString(res.value) || len(res.value) > MaxOptionValueBytes {
		r.raiseHostError(L, errors.New("host returned invalid option value"))
		return 0
	}
	L.Push(glua.LString(res.value))
	return 1
}

// luaOptionSet 实现 blog.option_set(key, value)，返回 true；归属同样固定为当前 slug。
func (r *Runtime) luaOptionSet(L *glua.LState) int {
	r.hostErr = nil
	key := luaStringArg(L, 1, "key")
	value := luaStringArg(L, 2, "value")
	if !optionKeyRegexp.MatchString(key) {
		L.ArgError(1, "invalid option key")
		return 0
	}
	if !utf8.ValidString(value) || len(value) > MaxOptionValueBytes {
		L.ArgError(2, "option value is invalid or too long")
		return 0
	}
	if r.host == nil {
		r.raiseHostError(L, errHostUnavailable)
		return 0
	}
	_, err := callHost(r.callCtx, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, r.host.OptionSet(ctx, r.slug, key, value)
	})
	if err != nil {
		r.raiseHostError(L, err)
		return 0
	}
	L.Push(glua.LTrue)
	return 1
}

// luaLog 实现 blog.log(action, result[, detail])；长度与 UTF-8 在此校验，脱敏由 Host.Log 负责。
func (r *Runtime) luaLog(L *glua.LState) int {
	r.hostErr = nil
	action := luaStringArg(L, 1, "action")
	result := luaStringArg(L, 2, "result")
	detail := ""
	if L.GetTop() >= 3 && L.Get(3).Type() != glua.LTNil {
		detail = luaStringArg(L, 3, "detail")
	}
	if !utf8.ValidString(action) || action == "" || len(action) > MaxLogActionBytes {
		L.ArgError(1, "action must be non-empty valid UTF-8 and not too long")
		return 0
	}
	if !utf8.ValidString(result) || result == "" || len(result) > MaxLogResultBytes {
		L.ArgError(2, "result must be non-empty valid UTF-8 and not too long")
		return 0
	}
	if !utf8.ValidString(detail) || len(detail) > MaxLogDetailBytes {
		L.ArgError(3, "detail must be valid UTF-8 and not too long")
		return 0
	}
	if r.host == nil {
		r.raiseHostError(L, errHostUnavailable)
		return 0
	}
	entry := LogEntry{Slug: r.slug, Action: action, Result: result, Detail: detail}
	_, err := callHost(r.callCtx, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, r.host.Log(ctx, entry)
	})
	if err != nil {
		r.raiseHostError(L, err)
		return 0
	}
	return 0
}

// luaT 实现 blog.t(key, ...)：参数仅允许 string/number/boolean 原始值并转成字符串。
func (r *Runtime) luaT(L *glua.LState) int {
	r.hostErr = nil
	key := luaStringArg(L, 1, "key")
	if !translateKeyRegexp.MatchString(key) {
		L.ArgError(1, "invalid translation key")
		return 0
	}
	top := L.GetTop()
	argc := top - 1
	if argc < 0 {
		argc = 0
	}
	if argc > MaxTranslateArgs {
		L.ArgError(2, "too many translation arguments")
		return 0
	}
	args := make([]string, 0, argc)
	for i := 2; i <= top; i++ {
		s, ok := luaPrimitiveString(L.Get(i))
		if !ok {
			L.ArgError(i, "translation arguments must be strings, numbers or booleans")
			return 0
		}
		if !utf8.ValidString(s) || len(s) > MaxTranslateArgBytes {
			L.ArgError(i, "translation argument is invalid or too long")
			return 0
		}
		args = append(args, s)
	}
	if r.host == nil {
		r.raiseHostError(L, errHostUnavailable)
		return 0
	}
	text, err := callHost(r.callCtx, func(ctx context.Context) (string, error) {
		return r.host.T(ctx, r.slug, key, args...)
	})
	if err != nil {
		r.raiseHostError(L, err)
		return 0
	}
	if !utf8.ValidString(text) || len(text) > MaxTranslateResultBytes {
		r.raiseHostError(L, errors.New("host returned invalid translation text"))
		return 0
	}
	L.Push(glua.LString(text))
	return 1
}

// luaHTMLEscape 实现 blog.util.html_escape(s)，使用 html.EscapeString 转义 & < > ' "。
func (r *Runtime) luaHTMLEscape(L *glua.LState) int {
	s := luaStringArg(L, 1, "text")
	if !utf8.ValidString(s) || len(s) > MaxUtilStringBytes {
		L.ArgError(1, "text must be valid UTF-8 and not too long")
		return 0
	}
	L.Push(glua.LString(html.EscapeString(s)))
	return 1
}

// luaSlugValid 实现 blog.util.slug_valid(s)：判断是否匹配 ^[a-z0-9-]{1,64}$。
func (r *Runtime) luaSlugValid(L *glua.LState) int {
	s := luaStringArg(L, 1, "slug")
	// 超过最大长度的输入不可能匹配；避免在不可中断的 Go 正则上消耗超时预算。
	if len(s) > 64 || !utf8.ValidString(s) || !slugRegexp.MatchString(s) {
		L.Push(glua.LFalse)
		return 1
	}
	L.Push(glua.LTrue)
	return 1
}

// luaTimeFormat 实现 blog.util.time_format(ts[, layout])：Unix 秒按服务器本地时区格式化。
// 布局采用 Go time.Layout 语法，缺省为 "2006-01-02 15:04:05"。
func (r *Runtime) luaTimeFormat(L *glua.LState) int {
	num, ok := L.Get(1).(glua.LNumber)
	if !ok {
		L.ArgError(1, "timestamp must be a number")
		return 0
	}
	f := float64(num)
	if math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) || f < -62135596800 || f > 253402300799 {
		L.ArgError(1, "timestamp must be an integer number of seconds in range 0001-01-01..9999-12-31")
		return 0
	}
	layout := "2006-01-02 15:04:05"
	if L.GetTop() >= 2 && L.Get(2).Type() != glua.LTNil {
		custom := luaStringArg(L, 2, "layout")
		if !utf8.ValidString(custom) || len(custom) > MaxTimeLayoutBytes || strings.ContainsRune(custom, '\x00') {
			L.ArgError(2, "layout is invalid or too long")
			return 0
		}
		layout = custom
	}
	L.Push(glua.LString(time.Unix(int64(f), 0).In(time.Local).Format(layout)))
	return 1
}

// luaPrimitiveString 只把 Lua 原始标量转换为字符串；表、函数、userdata 等一律拒绝。
func luaPrimitiveString(lv glua.LValue) (string, bool) {
	switch v := lv.(type) {
	case glua.LString:
		return string(v), true
	case glua.LNumber:
		return v.String(), true
	case glua.LBool:
		if bool(v) {
			return "true", true
		}
		return "false", true
	default:
		return "", false
	}
}

type hostOutcome[T any] struct {
	value T
	err   error
}

// callHost 以 goroutine + select 严格执行宿主回调的期限：宿主即使忽略 ctx，Lua 也能在
// 期限到达时收到错误并按策略失败，而不是把请求拖死。晚到的结果写入容量 1 的缓冲通道，
// 不会阻塞泄漏的 goroutine；宿主若长期忽略 ctx 仍可能多留一个 goroutine 直到其自行返回。
func callHost[T any](ctx context.Context, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if ctx.Done() == nil {
		return protectHostCall(ctx, fn)
	}
	ch := make(chan hostOutcome[T], 1)
	go func() {
		value, err := protectHostCall(ctx, fn)
		ch <- hostOutcome[T]{value: value, err: err}
	}()
	select {
	case out := <-ch:
		return out.value, out.err
	case <-ctx.Done():
		// 若结果刚好已就绪则优先采用，避免边界抖动；否则按超时/取消返回。
		select {
		case out := <-ch:
			return out.value, out.err
		default:
			return zero, ctx.Err()
		}
	}
}

func protectHostCall[T any](ctx context.Context, fn func(context.Context) (T, error)) (value T, err error) {
	defer func() {
		if p := recover(); p != nil {
			var zero T
			value = zero
			err = fmt.Errorf("host callback panicked: %v", p)
		}
	}()
	return fn(ctx)
}
