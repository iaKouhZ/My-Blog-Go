package lua

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"

	glua "github.com/yuin/gopher-lua"
)

// ErrorCode 是稳定的结构化错误分类，供调用方按失败策略处理与审计，不依赖易变的文本。
type ErrorCode string

const (
	// CodeManifest 表示 plugin.json 缺失、非法或包含 L2 禁止的声明。
	CodeManifest ErrorCode = "invalid_manifest"
	// CodeScript 表示 main.lua 缺失、不是普通文件或超过大小上限。
	CodeScript ErrorCode = "invalid_script"
	// CodeSyntax 表示 main.lua 编译失败。
	CodeSyntax ErrorCode = "syntax_error"
	// CodeRuntime 表示 Lua 回调运行期的一般错误（如显式 error、递归过深）。
	CodeRuntime ErrorCode = "runtime_error"
	// CodeTimeout 表示超过单次执行的墙钟超时（含调用方更早的期限）。
	CodeTimeout ErrorCode = "timeout"
	// CodeInstructionLimit 表示超过单次执行的指令预算。
	CodeInstructionLimit ErrorCode = "instruction_limit"
	// CodeCanceled 表示调用方取消了上下文。
	CodeCanceled ErrorCode = "canceled"
	// CodeNotAllowed 表示请求了清单外或 L2 不允许的钩子。
	CodeNotAllowed ErrorCode = "not_allowed"
	// CodeInvalidArgument 表示跨边界数据（上下文表、参数等）不符合约定。
	CodeInvalidArgument ErrorCode = "invalid_argument"
	// CodeHost 表示宿主回调返回错误或 panic。
	CodeHost ErrorCode = "host_error"
	// CodeInvalidReturn 表示回调返回值不是允许的 nil/bool/string/table 结构。
	CodeInvalidReturn ErrorCode = "invalid_return"
	// CodeHookNotRegistered 表示清单声明了钩子但 main.lua 没有调用 blog.on 注册回调。
	CodeHookNotRegistered ErrorCode = "hook_not_registered"
	// CodeClosed 表示运行时已关闭。
	CodeClosed ErrorCode = "closed"
	// CodeInternal 表示运行时自身 panic 等内部故障。
	CodeInternal ErrorCode = "internal_error"
)

// 哨兵错误。返回的 *Error 可用 errors.Is 与它们比较；超时/取消错误同时可用
// errors.Is(err, context.DeadlineExceeded / context.Canceled) 判断。
var (
	ErrInvalidManifest   = errors.New("lua: invalid manifest")
	ErrInvalidScript     = errors.New("lua: invalid script")
	ErrSyntax            = errors.New("lua: syntax error")
	ErrRuntime           = errors.New("lua: runtime error")
	ErrTimeout           = errors.New("lua: timeout")
	ErrInstructionLimit  = errors.New("lua: instruction limit exceeded")
	ErrCanceled          = errors.New("lua: canceled")
	ErrNotAllowed        = errors.New("lua: not allowed")
	ErrInvalidArgument   = errors.New("lua: invalid argument")
	ErrHost              = errors.New("lua: host error")
	ErrInvalidReturn     = errors.New("lua: invalid return value")
	ErrHookNotRegistered = errors.New("lua: hook not registered")
	ErrClosed            = errors.New("lua: runtime closed")
	ErrInternal          = errors.New("lua: internal error")
)

// Error 是 L2 运行时返回的结构化错误。
//
// Error() 只输出稳定的错误分类、slug、钩子名与已净化的短消息，不包含绝对路径、Go
// 堆栈或 Lua traceback；底层原因（如宿主错误、context 错误）放在 Cause 中，供调用方写内部日志。
type Error struct {
	Code    ErrorCode
	Slug    string
	Hook    string
	Message string
	Cause   error
}

// Error 实现 error。
func (e *Error) Error() string {
	if e == nil {
		return "<lua: nil error>"
	}
	var b strings.Builder
	b.WriteString("lua")
	if e.Slug != "" {
		b.WriteString("[")
		b.WriteString(e.Slug)
		b.WriteString("]")
	}
	b.WriteString(": ")
	if e.Hook != "" {
		b.WriteString(e.Hook)
		b.WriteString(": ")
	}
	b.WriteString(string(e.Code))
	if e.Message != "" {
		b.WriteString(": ")
		b.WriteString(e.Message)
	}
	return b.String()
}

// Unwrap 返回底层原因（宿主错误、context 错误或指令上限哨兵）。
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// Is 支持把结构化错误映射到导出的哨兵错误。
func (e *Error) Is(target error) bool {
	if e == nil {
		return false
	}
	return sentinelFor(e.Code) == target
}

func sentinelFor(code ErrorCode) error {
	switch code {
	case CodeManifest:
		return ErrInvalidManifest
	case CodeScript:
		return ErrInvalidScript
	case CodeSyntax:
		return ErrSyntax
	case CodeRuntime:
		return ErrRuntime
	case CodeTimeout:
		return ErrTimeout
	case CodeInstructionLimit:
		return ErrInstructionLimit
	case CodeCanceled:
		return ErrCanceled
	case CodeNotAllowed:
		return ErrNotAllowed
	case CodeInvalidArgument:
		return ErrInvalidArgument
	case CodeHost:
		return ErrHost
	case CodeInvalidReturn:
		return ErrInvalidReturn
	case CodeHookNotRegistered:
		return ErrHookNotRegistered
	case CodeClosed:
		return ErrClosed
	case CodeInternal:
		return ErrInternal
	default:
		return nil
	}
}

// newErr 构造结构化错误；Hook 只有符合钩子名格式时才写入展示字段，避免把任意输入带进日志。
func newErr(code ErrorCode, slug, hook, message string, cause error) *Error {
	return &Error{
		Code:    code,
		Slug:    slug,
		Hook:    safeHookName(hook),
		Message: message,
		Cause:   cause,
	}
}

func ctxError(slug, hook string, err error) *Error {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return newErr(CodeTimeout, slug, hook, "插件执行超时", err)
	case errors.Is(err, context.Canceled):
		return newErr(CodeCanceled, slug, hook, "插件执行已取消", err)
	default:
		return newErr(CodeCanceled, slug, hook, "插件执行已中止", err)
	}
}

const (
	maxErrorMessageBytes = 300
	maxLuaErrorTextBytes = 4096
)

var luaLocationPrefix = regexp.MustCompile(`^(?:[A-Za-z0-9_.-]+\.lua(?:\s+at\s+EOF)?|<[^>]*>)(?::[0-9]+)?:\s*`)

// luaErrorMessage 只取 Lua 错误对象里的字符串消息，绝不拼接 ApiError 的 StackTrace。
func luaErrorMessage(err error) string {
	if err == nil {
		return ""
	}
	if apiErr, ok := err.(*glua.ApiError); ok {
		if s, ok := apiErr.Object.(glua.LString); ok {
			return string(s)
		}
		return ""
	}
	return err.Error()
}

// sanitizeLuaError 生成可返回给调用方的 Lua 错误短消息：去位置前缀、折叠控制字符、截断。
func sanitizeLuaError(err error) string {
	raw := luaErrorMessage(err)
	if raw == "" {
		return "插件运行出错"
	}
	if i := strings.IndexAny(raw, "\r\n"); i >= 0 {
		raw = raw[:i]
	}
	raw = strings.TrimSpace(raw)
	raw = luaLocationPrefix.ReplaceAllString(raw, "")
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "插件运行出错"
	}
	return sanitizeText(raw, maxErrorMessageBytes)
}

func sanitizeText(s string, maxBytes int) string {
	s = strings.ToValidUTF8(s, "?")
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	return truncateUTF8(out, maxBytes)
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	const suffix = "…"
	limit := maxBytes - len(suffix)
	if limit < 0 {
		limit = 0
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + suffix
}
