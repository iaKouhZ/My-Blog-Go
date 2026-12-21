package hook

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func mustOn(t *testing.T, b *Bus, event string, priority int, policy Policy, fn Callback) {
	t.Helper()
	if err := b.On(event, priority, policy, fn); err != nil {
		t.Fatalf("On(%s) 失败: %v", event, err)
	}
}

func TestPriorityStableOrder(t *testing.T) {
	bus := NewBus()
	var order []string
	add := func(name string, priority int) {
		mustOn(t, bus, "demo_action", priority, FailOpen, func(ctx context.Context, args ...any) (any, error) {
			order = append(order, name)
			return nil, nil
		})
	}
	add("a", 10)
	add("b", 10)
	add("c", -5)
	add("d", 20)
	add("e", 0)

	if errs := bus.Do(context.Background(), "demo_action", "x"); len(errs) != 0 {
		t.Fatalf("Do 不应有错误: %v", errs)
	}
	want := []string{"c", "e", "a", "b", "d"}
	if len(order) != len(want) {
		t.Fatalf("执行顺序长度 = %v", order)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("执行顺序 = %v, 期望 %v", order, want)
		}
	}

	entries := bus.Entries("demo_action")
	if len(entries) != 5 || entries[0].Owner != "" || entries[0].Priority != -5 {
		t.Fatalf("Entries 快照不符合预期: %+v", entries)
	}
	if !bus.Has("demo_action") || bus.Has("missing") {
		t.Fatalf("Has 判定异常")
	}
}

func TestApplyFilterChain(t *testing.T) {
	bus := NewBus()
	record := func(tag string) Callback {
		return func(ctx context.Context, args ...any) (any, error) {
			if len(args) < 2 {
				t.Errorf("过滤器缺少 value 或附加参数: %v", args)
				return args[0], nil
			}
			if args[1] != "extra" {
				t.Errorf("附加参数 = %v", args[1])
			}
			return args[0].(string) + "-" + tag, nil
		}
	}
	mustOn(t, bus, "post_content", 20, FailOpen, record("3"))
	mustOn(t, bus, "post_content", 10, FailOpen, record("1"))
	mustOn(t, bus, "post_content", 10, FailOpen, record("2"))

	got, err := bus.Apply(context.Background(), "post_content", "start", "extra")
	if err != nil {
		t.Fatalf("Apply 失败: %v", err)
	}
	if got != "start-1-2-3" {
		t.Fatalf("过滤结果 = %v", got)
	}
	// 空事件原样返回。
	got, err = bus.Apply(context.Background(), "empty", "unchanged")
	if err != nil || got != "unchanged" {
		t.Fatalf("空事件 Apply = (%v, %v)", got, err)
	}
}

func TestFailCloseStops(t *testing.T) {
	sentinel := errors.New("interceptor down")
	var handlerCalls []ErrorRecord
	bus := NewBus(WithErrorHandler(func(rec ErrorRecord) { handlerCalls = append(handlerCalls, rec) }))
	ran3 := false
	mustOn(t, bus, "comment_pre_save", 10, FailClose, func(ctx context.Context, args ...any) (any, error) {
		return "allowed", nil
	})
	if err := bus.OnOwned("comment-tool", "comment_pre_save", 20, FailClose, func(ctx context.Context, args ...any) (any, error) {
		return nil, sentinel
	}); err != nil {
		t.Fatal(err)
	}
	mustOn(t, bus, "comment_pre_save", 30, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		ran3 = true
		return "third", nil
	})

	got, err := bus.Apply(context.Background(), "comment_pre_save", "allowed")
	if got != "allowed" {
		t.Fatalf("FailClose 应返回已成功回调的当前值，got=%v", got)
	}
	var ce *CallbackError
	if !errors.As(err, &ce) {
		t.Fatalf("应返回 *CallbackError，got=%T %v", err, err)
	}
	if ce.Event != "comment_pre_save" || ce.Owner != "comment-tool" || ce.Policy != FailClose {
		t.Fatalf("CallbackError 字段异常: %+v", ce)
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("CallbackError 应包装原始错误: %v", err)
	}
	if ran3 {
		t.Fatal("FailClose 失败后不应继续执行后续回调")
	}
	recs := bus.Errors()
	if len(recs) != 1 || recs[0].Event != "comment_pre_save" || recs[0].Owner != "comment-tool" ||
		recs[0].Policy != FailClose || !errors.Is(recs[0].Err, sentinel) || recs[0].At.IsZero() {
		t.Fatalf("ErrorRecord 异常: %+v", recs)
	}
	if len(handlerCalls) != 1 || !errors.Is(handlerCalls[0].Err, sentinel) {
		t.Fatalf("OnError 应收到一次失败通知: %+v", handlerCalls)
	}

	// Do 同样应在 FailClose 失败处中止，并返回该错误。
	bus2 := NewBus()
	ran := false
	mustOn(t, bus2, "post_pre_save", 10, FailClose, func(ctx context.Context, args ...any) (any, error) {
		return nil, sentinel
	})
	mustOn(t, bus2, "post_pre_save", 20, FailClose, func(ctx context.Context, args ...any) (any, error) {
		ran = true
		return nil, nil
	})
	errs := bus2.Do(context.Background(), "post_pre_save")
	if len(errs) != 1 || !errors.Is(errs[0], sentinel) || ran {
		t.Fatalf("Do FailClose 行为异常: errs=%v ran=%v", errs, ran)
	}
	if len(bus2.Errors()) != 1 {
		t.Fatalf("Do FailClose 应记录一条失败记录: %+v", bus2.Errors())
	}
}

func TestFailOpenSkipsAndRecords(t *testing.T) {
	boom := errors.New("presenter crashed")
	var notified []ErrorRecord
	bus := NewBus(WithErrorHandler(func(rec ErrorRecord) { notified = append(notified, rec) }))
	mustOn(t, bus, "post_content", 10, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		return args[0].(string) + "-one", nil
	})
	if err := bus.OnOwned("broken-widget", "post_content", 20, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		return "corrupted", boom
	}); err != nil {
		t.Fatal(err)
	}
	mustOn(t, bus, "post_content", 30, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		return args[0].(string) + "-three", nil
	})

	got, err := bus.Apply(context.Background(), "post_content", "v")
	if err != nil {
		t.Fatalf("FailOpen 不应向调用方返回错误: %v", err)
	}
	if got != "v-one-three" {
		t.Fatalf("FailOpen 应跳过失败回调并继续，got=%v", got)
	}
	recs := bus.Errors()
	if len(recs) != 1 || recs[0].Event != "post_content" || recs[0].Owner != "broken-widget" ||
		recs[0].Policy != FailOpen || !errors.Is(recs[0].Err, boom) {
		t.Fatalf("FailOpen ErrorRecord 异常: %+v", recs)
	}
	if len(notified) != 1 || !errors.Is(notified[0].Err, boom) {
		t.Fatalf("OnError 通知异常: %+v", notified)
	}

	// Do：失败回调被跳过，其余动作继续；错误通过返回切片与记录暴露，而不是静默吞掉。
	var order []string
	bus2 := NewBus()
	mustOn(t, bus2, "front_footer", 10, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		order = append(order, "a")
		return nil, nil
	})
	mustOn(t, bus2, "front_footer", 20, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		order = append(order, "b")
		return nil, boom
	})
	mustOn(t, bus2, "front_footer", 30, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		order = append(order, "c")
		return nil, nil
	})
	errs := bus2.Do(context.Background(), "front_footer")
	if len(order) != 3 || order[2] != "c" {
		t.Fatalf("FailOpen Do 应继续执行后续回调: %v", order)
	}
	if len(errs) != 1 || !errors.Is(errs[0], boom) {
		t.Fatalf("Do 应返回 FailOpen 失败信息: %v", errs)
	}
	if len(bus2.Errors()) != 1 {
		t.Fatalf("FailOpen Do 应记录失败: %+v", bus2.Errors())
	}
}

func TestOwnershipNestedAndRestore(t *testing.T) {
	bus := NewBus()
	caller := WithOwner(context.Background(), "caller")
	if OwnerFromContext(caller) != "caller" || OwnerFromContext(nil) != "" {
		t.Fatal("OwnerFromContext 基础行为异常")
	}

	childCalls := 0
	childErr := errors.New("child failed")
	if err := bus.OnOwned("plugin-b", "child_event", 10, FailClose, func(ctx context.Context, args ...any) (any, error) {
		childCalls++
		if got := OwnerFromContext(ctx); got != "plugin-b" {
			t.Errorf("子回调归属 = %q, 期望 plugin-b", got)
		}
		panic(childErr) // panic 也必须走策略并被恢复
	}); err != nil {
		t.Fatal(err)
	}

	var insideAfterChild, insideAfterNested string
	var nestedRegistered bool
	parentErr := bus.Register(WithOwner(context.Background(), "plugin-a"), Spec{
		Event: "parent_event", Priority: 10, Policy: FailClose,
		Callback: func(ctx context.Context, args ...any) (any, error) {
			if got := OwnerFromContext(ctx); got != "plugin-a" {
				t.Errorf("父回调归属 = %q, 期望 plugin-a", got)
			}
			// 嵌套分发：归属切换为 plugin-b，返回后恢复为 plugin-a。
			errs := bus.Do(ctx, "child_event")
			if len(errs) != 1 {
				t.Errorf("嵌套 Do 错误数 = %d", len(errs))
			}
			var ce *CallbackError
			if !errors.As(errs[0], &ce) || ce.Owner != "plugin-b" || !errors.Is(ce.Err, ErrCallbackPanic) {
				t.Errorf("嵌套错误归属/panic 包装异常: %#v", errs[0])
			}
			insideAfterChild = OwnerFromContext(ctx)

			// 回调内注册：Register 继承当前 ctx 归属 plugin-a。
			if err := bus.Register(ctx, Spec{
				Event: "nested_registered", Priority: 5, Policy: FailOpen,
				Callback: func(ctx context.Context, args ...any) (any, error) {
					insideAfterNested = OwnerFromContext(ctx)
					return nil, nil
				},
			}); err != nil {
				return nil, err
			}
			nestedRegistered = true
			return "done", errors.New("parent logical error")
		},
	})
	if parentErr != nil {
		t.Fatal(parentErr)
	}

	got, err := bus.Apply(caller, "parent_event", "in")
	if got != "in" {
		// FailClose 回调报错时其返回值无效，Apply 保留进入该回调前的值。
		t.Fatalf("Apply 结果 = %v", got)
	}
	var ce *CallbackError
	if !errors.As(err, &ce) || ce.Owner != "plugin-a" {
		t.Fatalf("父回调错误应归属 plugin-a: %v", err)
	}
	if insideAfterChild != "plugin-a" {
		t.Fatalf("嵌套分发后归属未恢复: %q", insideAfterChild)
	}
	if !nestedRegistered || childCalls != 1 {
		t.Fatalf("嵌套调用状态异常: registered=%v childCalls=%d", nestedRegistered, childCalls)
	}
	if OwnerFromContext(caller) != "caller" {
		t.Fatalf("调用方上下文归属被修改: %q", OwnerFromContext(caller))
	}

	// 调用方 ctx 的归属不应泄漏给内核回调；嵌套注册的回调保持 plugin-a 归属。
	if err := bus.On("kernel_event", 10, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		if got := OwnerFromContext(ctx); got != "" {
			t.Errorf("内核回调归属 = %q, 期望空", got)
		}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if errs := bus.Do(caller, "kernel_event"); len(errs) != 0 {
		t.Fatalf("内核事件 Do 错误: %v", errs)
	}
	if errs := bus.Do(context.Background(), "nested_registered"); len(errs) != 0 {
		t.Fatalf("嵌套注册事件 Do 错误: %v", errs)
	}
	if insideAfterNested != "plugin-a" {
		t.Fatalf("嵌套注册回调归属 = %q, 期望 plugin-a", insideAfterNested)
	}

	recs := bus.Errors()
	if len(recs) != 2 {
		t.Fatalf("错误记录数 = %d，期望 2: %+v", len(recs), recs)
	}
	if recs[0].Event != "child_event" || recs[0].Owner != "plugin-b" || recs[1].Owner != "plugin-a" {
		t.Fatalf("错误记录归属异常: %+v", recs)
	}
}

func TestContextTimeoutFailClose(t *testing.T) {
	bus := NewBus()
	mustOn(t, bus, "comment_write_allowed", 10, FailClose, func(ctx context.Context, args ...any) (any, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	got, err := bus.Apply(ctx, "comment_write_allowed", true, "create", 1)
	elapsed := time.Since(start)
	if got != true {
		t.Fatalf("FailClose 超时应返回原值，got=%v", got)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("超时错误应匹配 context.DeadlineExceeded: %v", err)
	}
	var ce *CallbackError
	if !errors.As(err, &ce) || !ce.Timeout || ce.Policy != FailClose {
		t.Fatalf("超时 CallbackError 异常: %#v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("严格超时未及时返回: %v", elapsed)
	}
	recs := bus.Errors()
	if len(recs) != 1 || !errors.Is(recs[0].Err, context.DeadlineExceeded) {
		t.Fatalf("超时错误记录异常: %+v", recs)
	}
}

func TestTimeoutFailOpenSkipsEvenIfCallbackIgnoresContext(t *testing.T) {
	bus := NewBus()
	lateDone := make(chan struct{})
	mustOn(t, bus, "front_footer", 10, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		defer close(lateDone)
		time.Sleep(400 * time.Millisecond) // 故意不响应 ctx，验证总线严格计时
		return "late-value", nil
	})
	mustOn(t, bus, "front_footer", 20, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		return args[0].(string) + "-next", nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	got, err := bus.Apply(ctx, "front_footer", "orig")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("FailOpen 超时不应返回致命错误: %v", err)
	}
	if got != "orig" {
		// 分发共享同一个已过期的 ctx，后续回调同样按 FailOpen 跳过，值保持原样。
		t.Fatalf("FailOpen 超时应跳过失败回调并保留原值，got=%v", got)
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("总线未严格执行超时: %v", elapsed)
	}
	recs := bus.Errors()
	if len(recs) != 2 || recs[0].Policy != FailOpen || recs[1].Policy != FailOpen ||
		!errors.Is(recs[0].Err, context.DeadlineExceeded) || !errors.Is(recs[1].Err, context.DeadlineExceeded) {
		t.Fatalf("超时记录异常: %+v", recs)
	}
	<-lateDone // 让晚到回调在测试结束前收尾，避免泄漏到后续用例。
}

func TestDefaultTimeoutOption(t *testing.T) {
	bus := NewBus(WithDefaultTimeout(25 * time.Millisecond))
	mustOn(t, bus, "render", 10, FailClose, func(ctx context.Context, args ...any) (any, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
			return "late", nil
		}
	})
	start := time.Now()
	_, err := bus.Apply(context.Background(), "render", "html")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("默认超时应生效: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("默认超时未严格生效")
	}
	// 已有更早期限的调用方上下文优先。
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	_, err = bus.Apply(ctx, "render", "html")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("调用方期限应优先: %v", err)
	}
}

func TestInvalidRegistrationAndPolicies(t *testing.T) {
	bus := NewBus()
	noop := func(ctx context.Context, args ...any) (any, error) { return nil, nil }
	cases := []struct {
		name string
		err  error
	}{
		{"empty event", bus.On("", 10, FailOpen, noop)},
		{"bad event", bus.On("Bad-Event", 10, FailOpen, noop)},
		{"zero policy", bus.On("valid_event", 10, Policy(0), noop)},
		{"unknown policy", bus.On("valid_event", 10, Policy(99), noop)},
		{"nil callback", bus.On("valid_event", 10, FailOpen, nil)},
		{"bad owner", bus.OnOwned("bad owner!", "valid_event", 10, FailOpen, noop)},
		{"empty explicit owner", bus.OnOwned("", "valid_event", 10, FailOpen, noop)},
		{"ctx owner invalid", bus.Register(WithOwner(context.Background(), "x/y"), Spec{Event: "valid_event", Priority: 1, Policy: FailOpen, Callback: noop})},
	}
	for _, tc := range cases {
		if tc.err == nil {
			t.Errorf("%s: 期望注册失败", tc.name)
			continue
		}
		if !errors.Is(tc.err, ErrInvalidRegistration) {
			t.Errorf("%s: 应包装 ErrInvalidRegistration: %v", tc.name, tc.err)
		}
	}
	if len(bus.Entries("valid_event")) != 0 {
		t.Fatal("非法注册不应写入注册表")
	}
	if Policy(0).Valid() || !FailClose.Valid() || !FailOpen.Valid() {
		t.Fatal("Policy.Valid 异常")
	}
	if FailClose.String() != "fail-close" || FailOpen.String() != "fail-open" || Policy(0).String() == "" {
		t.Fatal("Policy.String 异常")
	}
}

func TestErrorsBoundedClearAndHandlerPanic(t *testing.T) {
	var notified atomic.Int64
	bus := NewBus(
		WithMaxErrorRecords(2),
		WithErrorHandler(func(rec ErrorRecord) {
			n := notified.Add(1)
			if n == 1 {
				panic("observer bug")
			}
		}),
	)
	boom := errors.New("boom")
	if err := bus.On("presenter_event", 10, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		return nil, boom
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := bus.Apply(context.Background(), "presenter_event", "v"); err != nil {
			t.Fatalf("FailOpen 不应返回错误: %v", err)
		}
	}
	recs := bus.Errors()
	if len(recs) != 2 {
		t.Fatalf("保留记录数 = %d，期望 2", len(recs))
	}
	// 第一次通知 panic 被恢复并记为内部错误，之后两次通知把内部错误与最早的原始错误挤出窗口。
	if bus.DroppedErrors() != 2 {
		t.Fatalf("淘汰计数 = %d，期望 2", bus.DroppedErrors())
	}
	if notified.Load() != 3 {
		t.Fatalf("OnError 调用次数 = %d，期望 3", notified.Load())
	}
	for _, rec := range recs {
		if !errors.Is(rec.Err, boom) {
			t.Fatalf("窗口应保留最近的真实失败: %+v", recs)
		}
	}
	bus.ClearErrors()
	if len(bus.Errors()) != 0 || bus.DroppedErrors() != 0 {
		t.Fatal("ClearErrors 未清空")
	}
}

func TestRemoveOwnerAndSnapshot(t *testing.T) {
	bus := NewBus()
	mustOn(t, bus, "e1", 10, FailOpen, func(ctx context.Context, args ...any) (any, error) { return nil, nil })
	if err := bus.OnOwned("plugin-a", "e1", 20, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := bus.OnOwned("plugin-a", "e2", 10, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if n := bus.RemoveOwner("plugin-a"); n != 2 {
		t.Fatalf("RemoveOwner 移除数 = %d，期望 2", n)
	}
	if bus.Has("e2") || !bus.Has("e1") {
		t.Fatal("RemoveOwner 结果异常")
	}
	if entries := bus.Entries("e1"); len(entries) != 1 || entries[0].Owner != "" {
		t.Fatalf("e1 剩余项异常: %+v", entries)
	}
	// 回调内移除自身归属不影响本次分发快照，但后续分发不再包含。
	var calls int
	bus2 := NewBus()
	if err := bus2.OnOwned("p", "ev", 10, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		calls++
		bus2.RemoveOwner("p")
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := bus2.OnOwned("p", "ev", 20, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		calls++
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	bus2.Do(context.Background(), "ev")
	bus2.Do(context.Background(), "ev")
	if calls != 2 {
		t.Fatalf("快照语义调用次数 = %d，期望 2", calls)
	}
}

func TestDispatchRespectsParentDeadline(t *testing.T) {
	bus := NewBus(WithDefaultTimeout(20 * time.Millisecond))
	mustOn(t, bus, "front_sidebar", 10, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		time.Sleep(80 * time.Millisecond)
		return nil, nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	errs := bus.Do(ctx, "front_sidebar")
	elapsed := time.Since(start)
	if len(errs) != 0 {
		t.Fatalf("父 context 期限应覆盖默认 20ms: %v", errs)
	}
	if elapsed < 50*time.Millisecond {
		t.Fatalf("回调被默认超时提前截断: %v", elapsed)
	}
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer shortCancel()
	if errs := bus.Do(shortCtx, "front_sidebar"); len(errs) != 1 {
		t.Fatalf("更早的父期限仍应生效: %v", errs)
	}
}

func TestDoOwnedFiltersOwner(t *testing.T) {
	bus := NewBus()
	var called []string
	mustOn(t, bus, "front_sidebar", 10, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		called = append(called, "kernel")
		return nil, nil
	})
	if err := bus.OnOwned("bangumi-wall", "front_sidebar", 20, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		called = append(called, "bangumi-wall")
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := bus.OnOwned("other-plugin", "front_sidebar", 30, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		called = append(called, "other-plugin")
		return nil, errors.New("should not run")
	}); err != nil {
		t.Fatal(err)
	}
	if errs := bus.DoOwned(context.Background(), "bangumi-wall", "front_sidebar"); len(errs) != 0 {
		t.Fatalf("DoOwned 不应返回跳过归属的错误: %v", errs)
	}
	if len(called) != 1 || called[0] != "bangumi-wall" {
		t.Fatalf("DoOwned 执行集合 = %v，期望仅 bangumi-wall", called)
	}
	if len(bus.Errors()) != 0 {
		t.Fatalf("被跳过归属的错误不应记入总线: %+v", bus.Errors())
	}
}

func TestConcurrentAccess(t *testing.T) {
	var notified atomic.Int64
	bus := NewBus(
		WithMaxErrorRecords(16),
		WithErrorHandler(func(rec ErrorRecord) { notified.Add(1) }),
	)
	inc := func(ctx context.Context, args ...any) (any, error) {
		return args[0].(int) + 1, nil
	}
	for i := 0; i < 3; i++ {
		mustOn(t, bus, "acc", 10+i, FailOpen, inc)
	}
	mustOn(t, bus, "noisy", 10, FailOpen, func(ctx context.Context, args ...any) (any, error) {
		return nil, errors.New("noise")
	})
	const workers = 8
	const iterations = 25
	var wg sync.WaitGroup
	errsCh := make(chan error, workers*iterations)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			for i := 0; i < iterations; i++ {
				got, err := bus.Apply(ctx, "acc", 0)
				if err != nil || got != 3 {
					errsCh <- errors.New("acc 结果异常")
					return
				}
				if _, err := bus.Apply(ctx, "noisy", nil); err != nil {
					errsCh <- err
					return
				}
				owner := "temp-" + string(rune('a'+w))
				if err := bus.OnOwned(owner, "temp_event", i, FailOpen, inc); err != nil {
					errsCh <- err
					return
				}
				bus.Has("temp_event")
				bus.Entries("acc")
				bus.Errors()
				bus.RemoveOwner(owner)
			}
		}(w)
	}
	wg.Wait()
	close(errsCh)
	for err := range errsCh {
		t.Fatal(err)
	}
	if notified.Load() == 0 {
		t.Fatal("并发场景下 OnError 未被调用")
	}
	if len(bus.Errors()) > 16 {
		t.Fatalf("错误记录超出上限: %d", len(bus.Errors()))
	}
}
