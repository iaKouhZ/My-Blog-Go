package lua

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type tCall struct {
	slug string
	key  string
	args []string
}

// memHost 是线程安全的测试宿主，按 slug 分区保存选项。
type memHost struct {
	mu       sync.Mutex
	opts     map[string]map[string]string
	logs     []LogEntry
	getCalls []tCall
	setCalls []tCall
	tCalls   []tCall
	trans    map[string]string
}

func newMemHost() *memHost {
	return &memHost{
		opts:  make(map[string]map[string]string),
		trans: make(map[string]string),
	}
}

func (h *memHost) OptionGet(ctx context.Context, slug, key string) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.getCalls = append(h.getCalls, tCall{slug: slug, key: key})
	v, ok := h.opts[slug][key]
	return v, ok, nil
}

func (h *memHost) OptionSet(ctx context.Context, slug, key, value string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.setCalls = append(h.setCalls, tCall{slug: slug, key: key})
	if h.opts[slug] == nil {
		h.opts[slug] = make(map[string]string)
	}
	h.opts[slug][key] = value
	return nil
}

func (h *memHost) Log(ctx context.Context, entry LogEntry) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.logs = append(h.logs, entry)
	return nil
}

func (h *memHost) T(ctx context.Context, slug, key string, args ...string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.tCalls = append(h.tCalls, tCall{slug: slug, key: key, args: append([]string(nil), args...)})
	if format, ok := h.trans[key]; ok {
		anyArgs := make([]any, len(args))
		for i, a := range args {
			anyArgs[i] = a
		}
		return fmt.Sprintf(format, anyArgs...), nil
	}
	return key, nil
}

func (h *memHost) snapshot() (map[string]map[string]string, []LogEntry, []tCall, []tCall, []tCall) {
	h.mu.Lock()
	defer h.mu.Unlock()
	opts := make(map[string]map[string]string, len(h.opts))
	for slug, kv := range h.opts {
		cp := make(map[string]string, len(kv))
		for k, v := range kv {
			cp[k] = v
		}
		opts[slug] = cp
	}
	return opts, append([]LogEntry(nil), h.logs...), append([]tCall(nil), h.getCalls...),
		append([]tCall(nil), h.setCalls...), append([]tCall(nil), h.tCalls...)
}

func manifestFor(slug string, hooks ...string) string {
	hooksJSON, err := json.Marshal(hooks)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf(`{"slug":%q,"version":"1.0.0","hooks":%s}`, slug, hooksJSON)
}

func writePluginDir(t *testing.T, dir, manifestJSON, mainLua string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("创建插件目录失败: %v", err)
	}
	if manifestJSON != "" {
		if err := os.WriteFile(filepath.Join(dir, "plugin.json"), []byte(manifestJSON), 0o644); err != nil {
			t.Fatalf("写 plugin.json 失败: %v", err)
		}
	}
	if mainLua != "" {
		if err := os.WriteFile(filepath.Join(dir, "main.lua"), []byte(mainLua), 0o644); err != nil {
			t.Fatalf("写 main.lua 失败: %v", err)
		}
	}
	return dir
}

func writePlugin(t *testing.T, root, name, manifestJSON, mainLua string) string {
	t.Helper()
	return writePluginDir(t, filepath.Join(root, name), manifestJSON, mainLua)
}

func loadTestPlugin(t *testing.T, dir string, host Host, opts Options) *Runtime {
	t.Helper()
	// 功能类用例使用文档允许的公开上限，避免 -race 插桩放大执行时延导致偶发超时；
	// 默认值与本地上限由 TestManifestValidation/TestOptionsNormalization 直接核验。
	if opts.Timeout <= 0 {
		opts.Timeout = MaxTimeout
	}
	rt, err := LoadPlugin(context.Background(), dir, host, opts)
	if err != nil {
		t.Fatalf("LoadPlugin 失败: %v", err)
	}
	t.Cleanup(rt.Close)
	return rt
}

func loadSingleHook(t *testing.T, slug, hook, script string, host Host, opts Options) *Runtime {
	t.Helper()
	dir := writePlugin(t, t.TempDir(), "plugin", manifestFor(slug, hook), script)
	return loadTestPlugin(t, dir, host, opts)
}

func requireLuaError(t *testing.T, err error, code ErrorCode) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("期望错误码 %s，但得到 nil 错误", code)
	}
	var le *Error
	if !errors.As(err, &le) {
		t.Fatalf("期望 *lua.Error，得到 %T: %v", err, err)
	}
	if le.Code != code {
		t.Fatalf("错误码 = %s，期望 %s（err=%v）", le.Code, code, err)
	}
	return le
}

func requireNoPathLeak(t *testing.T, err error, forbidden ...string) {
	t.Helper()
	if err == nil {
		return
	}
	msg := err.Error()
	for _, bad := range append([]string{"stack traceback", "goroutine ", "Traceback", ".go:"}, forbidden...) {
		if bad != "" && strings.Contains(msg, bad) {
			t.Fatalf("错误消息泄露了 %q: %s", bad, msg)
		}
	}
}
