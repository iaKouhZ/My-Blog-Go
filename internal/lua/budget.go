package lua

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// budgetContext 同时承担父 context 的传播与 Lua VM 指令计量。
//
// gopher-lua v1.1.1 没有导出指令 hook API，但其 mainLoopWithContext 在每条 VM 指令前
// 调用一次 L.ctx.Done() 并 select 该通道。因此这里让 Done() 在每次调用时扣减预算，
// 耗尽后关闭 done 并令 Err() 返回 ErrInstructionLimit，VM 会在下一条指令处抛错终止。
// 该实现依赖固定版本 gopher-lua@v1.1.1 的逐指令 ctx 检查行为；升级依赖前必须重跑
// internal/lua 的无限循环/超时/指令上限测试。程序自身的代码不得把该 context 的 Done()
// 当普通只读方法反复调用。
type budgetContext struct {
	parent    context.Context
	remaining atomic.Int64
	done      chan struct{}
	closed    atomic.Bool
	exceeded  atomic.Bool

	mu  sync.Mutex
	err error
}

var _ context.Context = (*budgetContext)(nil)

func newBudgetContext(parent context.Context, limit int64) *budgetContext {
	b := &budgetContext{parent: parent, done: make(chan struct{})}
	b.remaining.Store(limit)
	return b
}

func (b *budgetContext) Deadline() (time.Time, bool) { return b.parent.Deadline() }
func (b *budgetContext) Value(key any) any           { return b.parent.Value(key) }

func (b *budgetContext) fail(err error) {
	b.mu.Lock()
	if b.err == nil {
		b.err = err
		close(b.done)
		b.closed.Store(true)
	}
	b.mu.Unlock()
}

// Done 每被调用一次视为执行了一条 VM 指令；优先响应父 context 的取消/超时。
func (b *budgetContext) Done() <-chan struct{} {
	if b.closed.Load() {
		return b.done
	}
	if parentDone := b.parent.Done(); parentDone != nil {
		select {
		case <-parentDone:
			b.fail(b.parent.Err())
			return b.done
		default:
		}
	}
	if b.remaining.Add(-1) <= 0 {
		b.exceeded.Store(true)
		b.fail(ErrInstructionLimit)
	}
	return b.done
}

// Err 返回使上下文结束的原因；尚未结束时返回 nil。
func (b *budgetContext) Err() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}
