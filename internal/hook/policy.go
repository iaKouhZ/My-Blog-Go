package hook

import "fmt"

// Policy 决定回调失败（返回错误、panic、超时/取消）时的处置策略。
//
// 零值不是合法策略：注册时必须显式选择，避免拦截型钩子被误注册为 fail-open。
type Policy int

const (
	// FailClose 用于拦截型钩子：失败立即中止分发并返回错误（默认拒绝本次写入）。
	FailClose Policy = iota + 1
	// FailOpen 用于展示型钩子：跳过失败回调、保留当前值并继续，同时记录错误。
	FailOpen
)

// Valid 报告策略是否为 FailClose 或 FailOpen。
func (p Policy) Valid() bool {
	return p == FailClose || p == FailOpen
}

// String 返回稳定的策略名称，供日志与审计使用。
func (p Policy) String() string {
	switch p {
	case FailClose:
		return "fail-close"
	case FailOpen:
		return "fail-open"
	default:
		return fmt.Sprintf("invalid-policy(%d)", int(p))
	}
}
