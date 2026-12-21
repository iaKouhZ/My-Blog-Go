// Package hook 提供进程内 WordPress 风格的动作/过滤器事件总线。
//
// 事件按优先级升序执行，同优先级保持注册顺序（稳定）。每个注册项带有归属 slug
// 与失败策略：拦截型 FailClose 在回调出错/超时/取消/panic 时立即中止并返回错误；
// 展示型 FailOpen 跳过失败回调、保留当前值并继续，但会把错误写入 ErrorRecord 并通知观察者。
// 总线并发安全；分发前对注册表取快照，回调内注册或移除不会影响本次分发。
package hook

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"sync"
	"time"
)

// Callback 是动作与过滤器共用的回调签名。
//
// 动作（Do）忽略返回值；过滤器（Apply）的第一个参数是当前值，成功返回的新值进入下一环。
type Callback func(ctx context.Context, args ...any) (any, error)

var (
	// ErrInvalidRegistration 表示注册参数非法（事件名、归属、策略或回调）。
	ErrInvalidRegistration = errors.New("hook: invalid registration")
	// ErrCallbackPanic 表示回调发生了 panic，已被恢复并转为普通错误。
	ErrCallbackPanic = errors.New("hook: callback panicked")
)

var (
	eventNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,127}$`)
	ownerPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)
)

// DefaultErrorRecordLimit 是未指定 WithMaxErrorRecords 时保留的失败记录条数上限。
const DefaultErrorRecordLimit = 256

// ErrorRecord 描述一次回调失败，供 Errors 查询或 OnError 实时收集。
type ErrorRecord struct {
	Event  string
	Owner  string
	Policy Policy
	Err    error
	At     time.Time
}

// CallbackError 包装单个回调的失败，并保留事件、归属与策略信息。
type CallbackError struct {
	Event   string
	Owner   string
	Policy  Policy
	Err     error
	Timeout bool
}

// Error 实现 error；超时/取消仍可通过 errors.Is 匹配 context 错误。
func (e *CallbackError) Error() string {
	owner := e.Owner
	if owner == "" {
		owner = "core"
	}
	msg := "unknown error"
	if e.Err != nil {
		msg = e.Err.Error()
	}
	if e.Timeout {
		return fmt.Sprintf("hook %s (owner %s, %s): timeout: %s", e.Event, owner, e.Policy, msg)
	}
	return fmt.Sprintf("hook %s (owner %s, %s): %s", e.Event, owner, e.Policy, msg)
}

// Unwrap 暴露底层错误，支持 errors.Is(err, context.DeadlineExceeded) 等判断。
func (e *CallbackError) Unwrap() error { return e.Err }

// Entry 是注册项的只读视图，供调试或测试核对分发顺序。
type Entry struct {
	Event    string
	Priority int
	Policy   Policy
	Owner    string
}

// Spec 是一次完整注册所需的全部字段。
type Spec struct {
	Event    string
	Priority int
	Policy   Policy
	Owner    string
	Callback Callback
}

// Option 在 NewBus 构造时配置总线。
type Option func(*Bus)

// WithDefaultTimeout 为没有 deadline 的调用设置每次分发默认超时；调用方上下文已设置任何 deadline
// （无论长于或短于默认值）时完全尊重调用方期限，不再叠加默认上限。
// 零或负值表示不设置总线级默认超时，完全依赖调用方上下文。
func WithDefaultTimeout(d time.Duration) Option {
	return func(b *Bus) {
		if d > 0 {
			b.defaultTimeout = d
		}
	}
}

// WithErrorHandler 注册失败观察者（如写日志/审计）。它在记录写入后被同步调用；
// 观察者自身 panic 会被恢复并记为一条内部错误，不会递归通知或中断分发。
func WithErrorHandler(fn func(ErrorRecord)) Option {
	return func(b *Bus) { b.onError = fn }
}

// WithMaxErrorRecords 设置内存中保留的最近失败记录条数；n<=0 时使用默认值。
func WithMaxErrorRecords(n int) Option {
	return func(b *Bus) {
		if n > 0 {
			b.maxErrors = n
		}
	}
}

type entry struct {
	event    string
	priority int
	policy   Policy
	owner    string
	callback Callback
	seq      uint64
}

// Bus 是事件总线。零值可用，但推荐通过 NewBus 构造。
type Bus struct {
	mu      sync.RWMutex
	entries map[string][]entry
	seq     uint64

	defaultTimeout time.Duration
	onError        func(ErrorRecord)
	maxErrors      int

	errMu   sync.Mutex
	errs    []ErrorRecord
	dropped uint64
}

// NewBus 创建独立的事件总线（不使用全局单例，便于测试与多实例隔离）。
func NewBus(opts ...Option) *Bus {
	b := &Bus{
		entries:   make(map[string][]entry),
		maxErrors: DefaultErrorRecordLimit,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(b)
		}
	}
	return b
}

// Register 按完整描述注册回调。
//
// Owner 为空时继承 ctx 中的归属（WithOwner），仍为空则归为内核；回调执行时收到的
// 上下文会携带注册项自身的归属，因此嵌套注册可继续按当前归属记账。
func (b *Bus) Register(ctx context.Context, spec Spec) error {
	owner := spec.Owner
	if owner == "" {
		owner = OwnerFromContext(ctx)
	}
	return b.add(spec.Event, spec.Priority, spec.Policy, owner, spec.Callback)
}

// On 归为内核（owner 为空）注册回调。插件/主题回调请使用 OnOwned，或在回调内用 Register 继承 ctx 归属。
func (b *Bus) On(event string, priority int, policy Policy, fn Callback) error {
	return b.add(event, priority, policy, "", fn)
}

// OnOwned 以指定插件/主题 slug 注册回调；owner 不能为空。
func (b *Bus) OnOwned(owner, event string, priority int, policy Policy, fn Callback) error {
	if owner == "" {
		return fmt.Errorf("%w: owner 不能为空", ErrInvalidRegistration)
	}
	return b.add(event, priority, policy, owner, fn)
}

func (b *Bus) add(event string, priority int, policy Policy, owner string, fn Callback) error {
	if b == nil {
		return fmt.Errorf("%w: nil Bus", ErrInvalidRegistration)
	}
	if !eventNamePattern.MatchString(event) {
		return fmt.Errorf("%w: 非法事件名 %q", ErrInvalidRegistration, event)
	}
	if !policy.Valid() {
		return fmt.Errorf("%w: 事件 %s 必须显式指定 FailClose 或 FailOpen", ErrInvalidRegistration, event)
	}
	if fn == nil {
		return fmt.Errorf("%w: 事件 %s 的回调为空", ErrInvalidRegistration, event)
	}
	if owner != "" && !ownerPattern.MatchString(owner) {
		return fmt.Errorf("%w: 非法归属 %q", ErrInvalidRegistration, owner)
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.entries == nil {
		b.entries = make(map[string][]entry)
	}
	b.seq++
	list := append(b.entries[event], entry{
		event:    event,
		priority: priority,
		policy:   policy,
		owner:    owner,
		callback: fn,
		seq:      b.seq,
	})
	// 低优先级先执行；同优先级按 seq 保持稳定插入顺序。
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].priority != list[j].priority {
			return list[i].priority < list[j].priority
		}
		return list[i].seq < list[j].seq
	})
	b.entries[event] = list
	return nil
}

func (b *Bus) snapshot(event string) []entry {
	if b == nil {
		return nil
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	list := b.entries[event]
	if len(list) == 0 {
		return nil
	}
	out := make([]entry, len(list))
	copy(out, list)
	return out
}

// Has 报告事件是否有已注册回调。
func (b *Bus) Has(event string) bool {
	if b == nil {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.entries[event]) > 0
}

// Entries 返回某事件当前注册项的只读快照，已按执行顺序排列（不暴露回调函数）。
func (b *Bus) Entries(event string) []Entry {
	list := b.snapshot(event)
	if len(list) == 0 {
		return nil
	}
	out := make([]Entry, len(list))
	for i, e := range list {
		out[i] = Entry{Event: e.event, Priority: e.priority, Policy: e.policy, Owner: e.owner}
	}
	return out
}

// RemoveOwner 移除指定归属（如插件禁用/卸载时的 slug）的全部回调，返回移除数量。
// owner 为空字符串时移除内核注册项。
func (b *Bus) RemoveOwner(owner string) int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	removed := 0
	for event, list := range b.entries {
		kept := make([]entry, 0, len(list))
		for _, e := range list {
			if e.owner == owner {
				removed++
				continue
			}
			kept = append(kept, e)
		}
		if len(kept) == 0 {
			delete(b.entries, event)
		} else {
			b.entries[event] = kept
		}
	}
	return removed
}

// Do 触发动作事件。返回本次遇到的所有失败（FailOpen 的失败也会记录并出现在返回切片中，
// 便于调用方写日志；FailClose 的失败会立即停止后续回调）。无失败时返回 nil。
func (b *Bus) Do(ctx context.Context, event string, args ...any) []error {
	return b.do(ctx, event, "", false, args...)
}

// DoOwned 仅触发指定归属（owner）注册的动作回调，用于兼容路由等需要隔离插件输出的场景。
// owner 为空串时只触发内核（无归属）回调；其他归属的回调既不执行也不记失败。
func (b *Bus) DoOwned(ctx context.Context, owner, event string, args ...any) []error {
	return b.do(ctx, event, owner, true, args...)
}

func (b *Bus) do(ctx context.Context, event, owner string, filterOwner bool, args ...any) []error {
	entries := b.snapshot(event)
	if len(entries) == 0 {
		return nil
	}
	callCtx, cancel := b.withDispatchTimeout(ctx)
	if cancel != nil {
		defer cancel()
	}
	var errs []error
	for _, e := range entries {
		if filterOwner && e.owner != owner {
			continue
		}
		cbCtx := WithOwner(callCtx, e.owner)
		_, err := b.execute(cbCtx, e.callback, args...)
		if err == nil {
			continue
		}
		ce := &CallbackError{Event: event, Owner: e.owner, Policy: e.policy, Err: err, Timeout: errors.Is(err, context.DeadlineExceeded)}
		b.recordError(ce)
		errs = append(errs, ce)
		if e.policy == FailClose {
			break
		}
	}
	return errs
}

// Apply 应用过滤器链并返回最终值。
//
// 每个回调收到 (ctx, 当前值, args...)。FailClose 回调失败时立即停止并返回当前值与 *CallbackError；
// FailOpen 回调失败时跳过该回调、保留当前值并记录错误，最终返回 (当前值, nil)。
func (b *Bus) Apply(ctx context.Context, event string, value any, args ...any) (any, error) {
	entries := b.snapshot(event)
	if len(entries) == 0 {
		return value, nil
	}
	callCtx, cancel := b.withDispatchTimeout(ctx)
	if cancel != nil {
		defer cancel()
	}
	current := value
	for _, e := range entries {
		cbCtx := WithOwner(callCtx, e.owner)
		callArgs := make([]any, 0, len(args)+1)
		callArgs = append(callArgs, current)
		callArgs = append(callArgs, args...)
		next, err := b.execute(cbCtx, e.callback, callArgs...)
		if err == nil {
			current = next
			continue
		}
		ce := &CallbackError{Event: event, Owner: e.owner, Policy: e.policy, Err: err, Timeout: errors.Is(err, context.DeadlineExceeded)}
		b.recordError(ce)
		if e.policy == FailClose {
			return current, ce
		}
		// FailOpen：跳过失败回调，current 保持进入该回调前的值。
	}
	return current, nil
}

func (b *Bus) withDispatchTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	// 调用方已声明期限（如网络展示钩子匹配 Wasm 网络预算）时完全尊重调用方期限，
	// 不再叠加默认超时；无期限时才使用总线默认 500ms 上限。
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, nil
	}
	if b.defaultTimeout > 0 {
		return context.WithTimeout(ctx, b.defaultTimeout)
	}
	return ctx, nil
}

type callResult struct {
	value any
	err   error
}

// execute 调用单个回调。带取消/超时的上下文会以 goroutine + select 严格计时：
// 即使回调不主动响应 ctx，分发也会在期限到达时立即返回（晚到的结果被缓冲通道丢弃）。
// 回调若忽略 ctx 可能短暂泄漏 goroutine，调用方应遵守约定、在回调内尊重 ctx。
func (b *Bus) execute(ctx context.Context, fn Callback, args ...any) (any, error) {
	if done := ctx.Done(); done != nil {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("hook: 上下文已结束: %w", err)
		}
		ch := make(chan callResult, 1)
		go func() {
			v, err := invokeCallback(ctx, fn, args...)
			ch <- callResult{value: v, err: err}
		}()
		select {
		case r := <-ch:
			return r.value, r.err
		case <-done:
			return nil, fmt.Errorf("hook: 回调超过上下文期限或被取消: %w", ctx.Err())
		}
	}
	return invokeCallback(ctx, fn, args...)
}

func invokeCallback(ctx context.Context, fn Callback, args ...any) (res any, err error) {
	defer func() {
		if r := recover(); r != nil {
			res = nil
			if e, ok := r.(error); ok {
				err = fmt.Errorf("%w: %w", ErrCallbackPanic, e)
			} else {
				err = fmt.Errorf("%w: %v", ErrCallbackPanic, r)
			}
		}
	}()
	return fn(ctx, args...)
}

func (b *Bus) recordError(ce *CallbackError) {
	rec := ErrorRecord{
		Event:  ce.Event,
		Owner:  ce.Owner,
		Policy: ce.Policy,
		Err:    ce.Err,
		At:     time.Now(),
	}
	b.errMu.Lock()
	b.appendRecordLocked(rec)
	b.errMu.Unlock()
	b.notify(rec)
}

// appendRecordLocked 以有界滑动窗口保存最近记录；调用方必须持有 errMu。
func (b *Bus) appendRecordLocked(rec ErrorRecord) {
	limit := b.maxErrors
	if limit <= 0 {
		limit = DefaultErrorRecordLimit
	}
	if len(b.errs) >= limit {
		copy(b.errs, b.errs[1:])
		b.errs[len(b.errs)-1] = rec
		b.dropped++
		return
	}
	b.errs = append(b.errs, rec)
}

func (b *Bus) notify(rec ErrorRecord) {
	if b.onError == nil {
		return
	}
	// 观察者故障不能中断分发；记录一条内部错误而不递归通知观察者。
	defer func() {
		if p := recover(); p != nil {
			internal := ErrorRecord{
				Event:  rec.Event,
				Owner:  rec.Owner,
				Policy: rec.Policy,
				Err:    fmt.Errorf("hook: error handler panicked: %v", p),
				At:     time.Now(),
			}
			b.errMu.Lock()
			b.appendRecordLocked(internal)
			b.errMu.Unlock()
		}
	}()
	b.onError(rec)
}

// Errors 返回当前保留的失败记录副本（按发生顺序，最多 maxErrors 条）。
func (b *Bus) Errors() []ErrorRecord {
	if b == nil {
		return nil
	}
	b.errMu.Lock()
	defer b.errMu.Unlock()
	if len(b.errs) == 0 {
		return nil
	}
	out := make([]ErrorRecord, len(b.errs))
	copy(out, b.errs)
	return out
}

// DroppedErrors 返回因超出保留上限而被淘汰的失败记录累计数（ClearErrors 会归零）。
func (b *Bus) DroppedErrors() uint64 {
	if b == nil {
		return 0
	}
	b.errMu.Lock()
	defer b.errMu.Unlock()
	return b.dropped
}

// ClearErrors 清空内存中保留的失败记录与淘汰计数；不影响已通过 OnError 送达观察者的记录。
func (b *Bus) ClearErrors() {
	if b == nil {
		return
	}
	b.errMu.Lock()
	b.errs = nil
	b.dropped = 0
	b.errMu.Unlock()
}
