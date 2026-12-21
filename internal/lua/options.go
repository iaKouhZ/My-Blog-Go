package lua

import "time"

// L2 执行限额。gopher-lua 没有可用的硬堆内存上限（其 SetMx 会轮询进程级内存并直接
// os.Exit，且对进程内其他插件不隔离，故绝不使用）；本运行时以“每条指令计数的预算 +
// 墙钟超时 + 调用栈/数据栈上限 + 脚本文件大小上限”约束 CPU 与栈空间，堆内存不设硬上限。
const (
	// DefaultTimeout 是单次 Load/Invoke 的默认墙钟超时。
	DefaultTimeout = 50 * time.Millisecond
	// MaxTimeout 是单次 Load/Invoke 可配置的墙钟超时上限；更大的配置会被截断到此值。
	MaxTimeout = 200 * time.Millisecond
	// DefaultInstructionLimit 是单次 Load/Invoke 的默认 Lua VM 指令预算。
	DefaultInstructionLimit int64 = 1_000_000
	// MaxInstructionLimit 是可配置的指令预算上限。
	MaxInstructionLimit int64 = 10_000_000
	// MaxManifestBytes 是 plugin.json 的大小上限。
	MaxManifestBytes int64 = 64 << 10
	// MaxScriptBytes 是 main.lua 的大小上限。
	MaxScriptBytes int64 = 256 << 10

	// maxHooksPerPlugin 限制单个清单可声明的钩子数量。
	maxHooksPerPlugin = 16
	// maxDefaultOptions 限制清单 default_options 条目数。
	maxDefaultOptions = 32
	// maxNameBytes / maxDescriptionBytes 限制清单可选元信息长度。
	maxNameBytes        = 128
	maxDescriptionBytes = 512

	// MaxOptionKeyBytes 与 MaxOptionValueBytes 限制 option_get/option_set 的键与值。
	MaxOptionKeyBytes   = 64
	MaxOptionValueBytes = 4096
	// MaxLogActionBytes / MaxLogResultBytes / MaxLogDetailBytes 限制 blog.log 参数长度。
	MaxLogActionBytes = 64
	MaxLogResultBytes = 64
	MaxLogDetailBytes = 1024
	// MaxTranslateKeyBytes / MaxTranslateArgs / MaxTranslateArgBytes / MaxTranslateResultBytes 限制 blog.t。
	MaxTranslateKeyBytes    = 128
	MaxTranslateArgs        = 8
	MaxTranslateArgBytes    = 256
	MaxTranslateResultBytes = 4096
	// MaxUtilStringBytes 限制 blog.util.html_escape 的输入长度。
	MaxUtilStringBytes = 64 << 10
	// MaxTimeLayoutBytes 限制 blog.util.time_format 的布局字符串长度。
	MaxTimeLayoutBytes = 64

	// sandboxCallStackSize 限制 Lua 调用栈深度，深递归会得到 stack overflow 而不是 Go 栈溢出。
	sandboxCallStackSize = 128
	// sandboxRegistrySize / sandboxRegistryMaxSize 限制 Lua 寄存器/数据栈槽位数量。
	sandboxRegistrySize    = 256
	sandboxRegistryMaxSize = 8192
	sandboxRegistryGrow    = 64
)

// Options 控制每个插件的 Load 与每次 Invoke 的执行预算。
//
// 零值即安全默认：Timeout=50ms，InstructionLimit=1,000,000。Timeout<=0 使用默认值，
// 超过 MaxTimeout(200ms) 会被截断；InstructionLimit<=0 使用默认值，超过上限会被截断。
type Options struct {
	// Timeout 是单次 LoadPlugin 执行 main.lua 或单次 Invoke 的墙钟超时。
	Timeout time.Duration
	// InstructionLimit 是单次 LoadPlugin/Invoke 内 Lua VM 可执行的指令条数预算。
	InstructionLimit int64
}

type limits struct {
	timeout      time.Duration
	instructions int64
}

func (o Options) normalize() limits {
	out := limits{timeout: o.Timeout, instructions: o.InstructionLimit}
	if out.timeout <= 0 {
		out.timeout = DefaultTimeout
	}
	if out.timeout > MaxTimeout {
		out.timeout = MaxTimeout
	}
	if out.instructions <= 0 {
		out.instructions = DefaultInstructionLimit
	}
	if out.instructions > MaxInstructionLimit {
		out.instructions = MaxInstructionLimit
	}
	return out
}
