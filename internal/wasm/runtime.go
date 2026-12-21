package wasm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

const (
	DefaultMemoryPages      = 256  // 16 MiB 内存硬限额。
	MaxMemoryPages          = 2048 // 管理员显式配置上限 128 MiB；默认远低于此。
	DefaultCallTimeout      = 50 * time.Millisecond
	DefaultRenderTimeout    = 200 * time.Millisecond
	MaxCallTimeout          = 200 * time.Millisecond
	DefaultNetworkTimeout   = 6 * time.Second  // 声明并获授权 http_fetch 的插件单次调用预算。
	MaxNetworkTimeout       = 10 * time.Second // 网络插件调用预算硬上限。
	FetchTimeout            = 5 * time.Second  // http_fetch 单次请求（DNS/拨号/TLS/响应）总预算。
	DefaultConcurrency      = 4
	MaxConcurrencyLimit     = 32
	MaxInputBytes           = 4 << 20
	MaxOutputBytes          = 1 << 20
	DefaultFetchResponseMax = 256 << 10
	MaxWasmBytes            = 8 << 20
)

// Host 是宿主白名单能力实现；slug 由运行时固定绑定，脚本无法指定其它插件命名空间。
type Host interface {
	Log(ctx context.Context, slug, action, result, detail string) error
	StorageGet(ctx context.Context, slug, key string) (value string, found bool, err error)
	StorageSet(ctx context.Context, slug, key, value string) error
	RenderData(ctx context.Context, name string) (string, bool)
}

// Options 控制资源硬限额；零值使用安全默认。
type Options struct {
	MemoryPages      uint32
	Timeout          time.Duration
	NetworkTimeout   time.Duration
	MaxConcurrency   int
	MaxFetchResponse int64
	// Clock 仅用于测试/宿主显式注入；零值使用系统 UTC 时钟，仍受 clock 能力授权门控。
	Clock func() time.Time
}

func normalizeOptions(o Options) Options {
	if o.MemoryPages == 0 {
		o.MemoryPages = DefaultMemoryPages
	}
	if o.MemoryPages > MaxMemoryPages {
		o.MemoryPages = MaxMemoryPages
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultCallTimeout
	}
	if o.Timeout > MaxCallTimeout {
		o.Timeout = MaxCallTimeout
	}
	if o.NetworkTimeout <= 0 {
		o.NetworkTimeout = DefaultNetworkTimeout
	}
	if o.NetworkTimeout > MaxNetworkTimeout {
		o.NetworkTimeout = MaxNetworkTimeout
	}
	if o.MaxConcurrency <= 0 {
		o.MaxConcurrency = DefaultConcurrency
	}
	if o.MaxConcurrency > MaxConcurrencyLimit {
		o.MaxConcurrency = MaxConcurrencyLimit
	}
	if o.MaxFetchResponse <= 0 {
		o.MaxFetchResponse = DefaultFetchResponseMax
	}
	if o.MaxFetchResponse > DefaultFetchResponseMax {
		o.MaxFetchResponse = DefaultFetchResponseMax
	}
	return o
}

// Runtime 同时用于普通 L3 插件与 theme-renderer；默认不注册 WASI，不挂载文件、环境变量或 sockets。
type Runtime struct {
	runtime  wazero.Runtime
	compiled wazero.CompiledModule
	host     Host
	opts     Options
	slug     string
	manifest *Manifest
	digest   string
	grants   Grant
	renderer bool

	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
	sem    chan struct{}
}

// LoadPlugin 读取插件目录并校验清单、授权子集与 Wasm 二进制；任何清单变更都会改变 Digest。
func LoadPlugin(ctx context.Context, dir string, host Host, grants Grant, opts Options) (*Runtime, error) {
	return loadPlugin(ctx, dir, host, grants, opts, false)
}

// LoadPluginBound 与 LoadPlugin 相同，但还要求 plugin.json 声明的 slug 与插件目录名一致。
// 内核加载 plugins/<slug> 时必须使用本入口，防止目录与清单身份混淆。
func LoadPluginBound(ctx context.Context, dir string, host Host, grants Grant, opts Options) (*Runtime, error) {
	return loadPlugin(ctx, dir, host, grants, opts, true)
}

func loadPlugin(ctx context.Context, dir string, host Host, grants Grant, opts Options, requireDirSlug bool) (*Runtime, error) {
	rawManifest, err := readRegularLimited(filepath.Join(dir, "plugin.json"), 65536)
	if err != nil {
		return nil, errors.New("plugin manifest unreadable")
	}
	manifest, digest, err := ParseManifest(rawManifest)
	if err != nil {
		return nil, err
	}
	if requireDirSlug && manifest.Slug != filepath.Base(filepath.Clean(dir)) {
		return nil, errors.New("manifest slug does not match plugin directory")
	}
	normalized, err := NormalizeGrant(manifest, grants)
	if err != nil {
		return nil, err
	}
	var module []byte
	for _, name := range []string{"plugin.wasm", "main.wasm"} {
		if data, readErr := readRegularLimited(filepath.Join(dir, name), MaxWasmBytes); readErr == nil {
			module = data
			break
		}
	}
	if len(module) == 0 {
		return nil, errors.New("wasm module missing or oversized")
	}
	rt, err := newRuntime(ctx, vmConfig{slug: manifest.Slug, module: module, host: host, opts: normalizeOptions(opts), manifest: &manifest, digest: digest, grants: normalized})
	if err != nil {
		return nil, err
	}
	return rt, nil
}

func readRegularLimited(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > max {
		return nil, errors.New("file invalid or too large")
	}
	// 以父目录为根打开，避免检查后被替换为指向外部的符号链接；打开后再核对描述符。
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > max {
		return nil, errors.New("file invalid or too large")
	}
	return io.ReadAll(io.LimitReader(f, max+1))
}

type vmConfig struct {
	slug     string
	module   []byte
	host     Host
	opts     Options
	manifest *Manifest
	digest   string
	grants   Grant
	renderer bool
}

func newRuntime(ctx context.Context, cfg vmConfig) (*Runtime, error) {
	rcfg := wazero.NewRuntimeConfig().
		WithMemoryLimitPages(cfg.opts.MemoryPages).
		WithCloseOnContextDone(true).
		WithDebugInfoEnabled(false)
	r := wazero.NewRuntimeWithConfig(ctx, rcfg)
	rt := &Runtime{runtime: r, host: cfg.host, opts: cfg.opts, slug: cfg.slug, manifest: cfg.manifest, digest: cfg.digest, grants: cfg.grants, renderer: cfg.renderer, sem: make(chan struct{}, cfg.opts.MaxConcurrency)}
	if err := rt.registerHost(ctx); err != nil {
		_ = r.Close(ctx)
		return nil, err
	}
	compiled, err := r.CompileModule(ctx, cfg.module)
	if err != nil {
		_ = r.Close(ctx)
		return nil, fmt.Errorf("compile wasm: %w", err)
	}
	rt.compiled = compiled
	return rt, nil
}

// Manifest 返回清单副本；theme-renderer 无 L3 清单时返回 nil。
func (r *Runtime) Manifest() *Manifest {
	if r == nil || r.manifest == nil {
		return nil
	}
	copied := *r.manifest
	copied.Hooks = append([]string(nil), r.manifest.Hooks...)
	return &copied
}

// Digest 返回授权绑定的清单 SHA-256。
func (r *Runtime) Digest() string { return r.digest }

// Grants 返回已授权的子集副本。
func (r *Runtime) Grants() Grant {
	return Grant{Storage: r.grants.Storage, HTTPFetch: append([]string(nil), r.grants.HTTPFetch...), ExtMedia: append([]string(nil), r.grants.ExtMedia...)}
}

type callState struct {
	rt *Runtime
}

type callStateKey struct{}

func callStateFrom(ctx context.Context) *callState {
	if ctx == nil {
		return nil
	}
	st, _ := ctx.Value(callStateKey{}).(*callState)
	return st
}

const (
	hostCodeOK       = 0
	hostCodeTooSmall = -2
	hostCodeDenied   = -3
	hostCodeFailed   = -4
)

// registerHost 只暴露显式白名单函数；未实例化 WASI，因此导入 WASI 的模块会直接实例化失败。
func (r *Runtime) registerHost(ctx context.Context) error {
	b := r.runtime.NewHostModuleBuilder("env")
	b.NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, actionPtr, actionLen, resultPtr, resultLen, detailPtr, detailLen uint32) int32 {
		st := callStateFrom(ctx)
		if st == nil {
			return hostCodeFailed
		}
		action, err1 := guestString(m, actionPtr, actionLen, 64)
		result, err2 := guestString(m, resultPtr, resultLen, 64)
		detail, err3 := guestString(m, detailPtr, detailLen, 1024)
		if err1 != nil || err2 != nil || err3 != nil {
			return hostCodeFailed
		}
		if st.rt.host == nil {
			return hostCodeFailed
		}
		if err := st.rt.host.Log(ctx, st.rt.slug, action, result, detail); err != nil {
			return hostCodeFailed
		}
		return hostCodeOK
	}).Export("log_write")
	b.NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, keyPtr, keyLen, outPtr, outMax uint32) int32 {
		st := callStateFrom(ctx)
		if st == nil || !st.rt.grants.Storage || st.rt.host == nil {
			return hostCodeDenied
		}
		key, err := guestString(m, keyPtr, keyLen, 64)
		if err != nil || !validStorageKey(key) {
			return hostCodeFailed
		}
		val, found, err := st.rt.host.StorageGet(ctx, st.rt.slug, key)
		if err != nil {
			return hostCodeFailed
		}
		if !found {
			return -1
		}
		if len(val) > 4096 {
			return hostCodeFailed
		}
		return guestWriteResult(m, outPtr, outMax, []byte(val))
	}).Export("storage_get")
	b.NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, keyPtr, keyLen, valPtr, valLen uint32) int32 {
		st := callStateFrom(ctx)
		if st == nil || !st.rt.grants.Storage || st.rt.host == nil {
			return hostCodeDenied
		}
		key, err := guestString(m, keyPtr, keyLen, 64)
		if err != nil || !validStorageKey(key) {
			return hostCodeFailed
		}
		val, err := guestString(m, valPtr, valLen, 4096)
		if err != nil {
			return hostCodeFailed
		}
		if err := st.rt.host.StorageSet(ctx, st.rt.slug, key, val); err != nil {
			return hostCodeFailed
		}
		return hostCodeOK
	}).Export("storage_set")
	b.NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, namePtr, nameLen, outPtr, outMax uint32) int32 {
		st := callStateFrom(ctx)
		if st == nil || st.rt.host == nil {
			return hostCodeDenied
		}
		name, err := guestString(m, namePtr, nameLen, 64)
		if err != nil || !validStorageKey(name) {
			return hostCodeFailed
		}
		val, ok := st.rt.host.RenderData(ctx, name)
		if !ok {
			return -1
		}
		if len(val) > 4096 {
			return hostCodeFailed
		}
		return guestWriteResult(m, outPtr, outMax, []byte(val))
	}).Export("render_data_get")
	b.NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, reqPtr, reqLen, respPtr, respMax uint32) int32 {
		st := callStateFrom(ctx)
		if st == nil {
			return hostCodeDenied
		}
		if len(st.rt.grants.HTTPFetch) == 0 {
			st.logCapabilityDenied(ctx, "http_fetch", fetchReasonNotAuthorized)
			return hostCodeDenied
		}
		req, err := guestBytes(m, reqPtr, reqLen, 1<<20)
		if err != nil {
			st.logCapabilityDenied(ctx, "http_fetch", fetchReasonInvalidRequest)
			return hostCodeFailed
		}
		resp, err := safeHTTPFetch(ctx, req, st.rt.grants.HTTPFetch, st.rt.opts.MaxFetchResponse)
		if err != nil {
			st.logCapabilityDenied(ctx, "http_fetch", fetchFailureReason(err))
			return hostCodeDenied
		}
		encoded, err := json.Marshal(resp)
		if err != nil || len(encoded) > MaxOutputBytes {
			return hostCodeFailed
		}
		return guestWriteResult(m, respPtr, respMax, encoded)
	}).Export("http_fetch")
	b.NewFunctionBuilder().WithFunc(func(ctx context.Context) int64 {
		st := callStateFrom(ctx)
		if st == nil || !st.rt.grants.Clock {
			if st != nil {
				st.logCapabilityDenied(ctx, "clock", "not_authorized")
			}
			return 0
		}
		if st.rt.opts.Clock != nil {
			return st.rt.opts.Clock().Unix()
		}
		return time.Now().Unix()
	}).Export("time_now")
	// AssemblyScript 等语言运行时的中止报告导出；仅记录中止，不向插件返回任何宿主细节。
	b.NewFunctionBuilder().WithFunc(func(ctx context.Context, _, _, _, _ uint32) {
		if st := callStateFrom(ctx); st != nil {
			st.logCapabilityDenied(ctx, "guest_abort", "runtime_abort")
		}
	}).Export("abort")
	_, err := b.Instantiate(ctx)
	if err != nil {
		return fmt.Errorf("instantiate host module: %w", err)
	}
	return nil
}

func (st *callState) logCapabilityDenied(ctx context.Context, capability, reason string) {
	if st == nil || st.rt == nil || st.rt.host == nil {
		return
	}
	_ = st.rt.host.Log(ctx, st.rt.slug, "wasm.capability_denied", "fail", capability+":"+reason)
}

func validStorageKey(key string) bool {
	if len(key) < 1 || len(key) > 64 {
		return false
	}
	for _, c := range key {
		if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '_' {
			return false
		}
	}
	return true
}

func guestBytes(m api.Module, ptr, length, limit uint32) ([]byte, error) {
	if m == nil || m.Memory() == nil || length > limit {
		return nil, errors.New("guest range invalid")
	}
	if length == 0 {
		return []byte{}, nil
	}
	if uint64(ptr)+uint64(length) > uint64(m.Memory().Size()) {
		return nil, errors.New("guest range out of bounds")
	}
	data, ok := m.Memory().Read(ptr, length)
	if !ok {
		return nil, errors.New("guest read failed")
	}
	return append([]byte(nil), data...), nil
}

func guestString(m api.Module, ptr, length, limit uint32) (string, error) {
	data, err := guestBytes(m, ptr, length, limit)
	if err != nil {
		return "", err
	}
	if !utf8Valid(data) {
		return "", errors.New("guest string invalid")
	}
	return string(data), nil
}

func utf8Valid(data []byte) bool {
	return strings.ToValidUTF8(string(data), "\uFFFD") == string(data)
}

func guestWriteResult(m api.Module, ptr, max uint32, data []byte) int32 {
	n := len(data)
	if n > math.MaxInt32 {
		return hostCodeTooSmall
	}
	if uint64(n) > uint64(max) {
		return hostCodeTooSmall
	}
	if m == nil || m.Memory() == nil || uint64(ptr)+uint64(n) > uint64(m.Memory().Size()) {
		return hostCodeFailed
	}
	if n == 0 {
		return 0
	}
	if !m.Memory().Write(ptr, data) {
		return hostCodeFailed
	}
	return int32(n)
}

// Invoke 以 JSON 为 ABI：调用导出函数 hook_<name>(input_ptr,input_len) -> packed(ptr,len)。
func (r *Runtime) Invoke(ctx context.Context, hookName string, input any) (any, error) {
	if r == nil || r.renderer {
		return nil, errors.New("wasm runtime unavailable")
	}
	if !hookPattern.MatchString(hookName) {
		return nil, errors.New("invalid hook name")
	}
	rawInput, err := json.Marshal(input)
	if err != nil {
		return nil, errors.New("input encoding failed")
	}
	rawOutput, err := r.invokeExport(ctx, "hook_"+hookName, rawInput)
	if err != nil {
		return nil, err
	}
	if len(rawOutput) == 0 {
		return nil, nil
	}
	var out any
	if err := json.Unmarshal(rawOutput, &out); err != nil {
		return nil, errors.New("plugin returned invalid JSON")
	}
	return out, nil
}

// callTimeout 为普通调用选择预算：声明并获授权 http_fetch 的插件使用有界网络预算，
// 非网络插件保持默认 50ms / 上限 200ms。
func (r *Runtime) callTimeout() time.Duration {
	if len(r.grants.HTTPFetch) > 0 && r.opts.NetworkTimeout > 0 {
		return r.opts.NetworkTimeout
	}
	return r.opts.Timeout
}

func (r *Runtime) invokeExport(parent context.Context, export string, input []byte) ([]byte, error) {
	if len(input) > MaxInputBytes {
		return nil, errors.New("wasm input exceeds limit")
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, errors.New("wasm runtime closed")
	}
	r.wg.Add(1)
	r.mu.Unlock()
	defer r.wg.Done()
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	case <-parent.Done():
		return nil, errors.New("wasm execution canceled before start")
	}
	callCtx, cancel := context.WithTimeout(parent, r.callTimeout())
	defer cancel()
	callCtx = context.WithValue(callCtx, callStateKey{}, &callState{rt: r})
	mod, err := r.runtime.InstantiateModule(callCtx, r.compiled, wazero.NewModuleConfig().
		WithName("").
		WithStartFunctions().
		WithStdout(io.Discard).
		WithStderr(io.Discard).
		WithStdin(nil))
	if err != nil {
		return nil, errors.New("wasm module instantiation denied or timed out")
	}
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), time.Second)
		defer closeCancel()
		_ = mod.Close(closeCtx)
	}()
	mem := mod.Memory()
	if mem == nil {
		return nil, errors.New("wasm module has no exported memory")
	}
	// 可选的 reactor/语言运行时初始化导出（AssemblyScript exportStart 等）；同样受超时、内存与权限约束。
	initFn := mod.ExportedFunction("_initialize")
	if initFn != nil {
		if _, err := initFn.Call(callCtx); err != nil {
			return nil, errors.New("wasm runtime initialization failed or timed out")
		}
	}
	allocFn := mod.ExportedFunction("alloc")
	if allocFn == nil {
		return nil, errors.New("wasm module missing alloc export")
	}
	handler := mod.ExportedFunction(export)
	if handler == nil {
		return nil, fmt.Errorf("wasm export %s missing", export)
	}
	allocRes, err := allocFn.Call(callCtx, uint64(len(input)))
	if err != nil || len(allocRes) != 1 {
		return nil, fmt.Errorf("wasm alloc failed or timed out: %v", err)
	}
	allocPtr := allocRes[0]
	if allocPtr == 0 || allocPtr > math.MaxUint32 || allocPtr+uint64(len(input)) > uint64(mem.Size()) {
		return nil, errors.New("wasm alloc returned invalid range")
	}
	inPtr := uint32(allocPtr)
	if len(input) > 0 && !mem.Write(inPtr, input) {
		return nil, errors.New("wasm memory write failed")
	}
	res, err := handler.Call(callCtx, uint64(inPtr), uint64(len(input)))
	if err != nil {
		return nil, fmt.Errorf("wasm execution failed or timed out: %v", err)
	}
	if len(res) != 1 {
		return nil, errors.New("wasm handler must return packed i64")
	}
	outPtr := uint32(res[0] & 0xffffffff)
	outLen := uint32(res[0] >> 32)
	if outLen == 0 {
		return []byte{}, nil
	}
	if outLen > MaxOutputBytes || outPtr == 0 {
		return nil, errors.New("wasm output exceeds limit or invalid pointer")
	}
	out, err := guestBytes(mod, outPtr, outLen, MaxOutputBytes)
	if err != nil {
		return nil, errors.New("wasm output out of bounds")
	}
	return out, nil
}

// Close 拒绝新调用、等待在途调用退出（受每次超时约束）并释放 wazero 资源。
func (r *Runtime) Close(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	r.mu.Unlock()
	r.wg.Wait()
	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = closeCtx
	if ctx != nil {
		return r.runtime.Close(ctx)
	}
	return r.runtime.Close(context.Background())
}

// Renderer 是 theme-renderer 专用包装，仅暴露 render 导出，不提供普通 L3 钩子调用。
type Renderer struct{ rt *Runtime }

// NewThemeRenderer 加载主题 renderer.wasm；默认单次 200ms、无网络/存储授权。
func NewThemeRenderer(ctx context.Context, wasmPath string, host Host, opts Options) (*Renderer, error) {
	module, err := readRegularLimited(wasmPath, MaxWasmBytes)
	if err != nil {
		return nil, errors.New("renderer wasm missing or oversized")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultRenderTimeout
	}
	rt, err := newRuntime(ctx, vmConfig{slug: "theme-renderer", module: module, host: host, opts: normalizeOptions(opts), renderer: true})
	if err != nil {
		return nil, err
	}
	return &Renderer{rt: rt}, nil
}

// Render 调用导出 render(input_ptr,input_len)->packed(ptr,len)，输入为 source/ctx JSON，输出候选 HTML。
func (r *Renderer) Render(ctx context.Context, source string, renderCtx map[string]any) (string, error) {
	if r == nil || r.rt == nil {
		return "", errors.New("renderer closed")
	}
	input, err := json.Marshal(map[string]any{"source": source, "ctx": renderCtx})
	if err != nil {
		return "", errors.New("render input encode failed")
	}
	raw, err := r.rt.invokeExport(ctx, "render", input)
	if err != nil {
		return "", err
	}
	if len(raw) == 0 {
		return "", nil
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text, nil
	}
	var obj struct {
		HTML string `json:"html"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if dec.Decode(&obj) == nil && obj.HTML != "" {
		return obj.HTML, nil
	}
	return string(raw), nil
}

// Close 关闭渲染扩展运行时。
func (r *Renderer) Close(ctx context.Context) error {
	if r == nil || r.rt == nil {
		return nil
	}
	return r.rt.Close(ctx)
}

var _ = strings.TrimSpace
