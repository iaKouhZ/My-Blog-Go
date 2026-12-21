# TinyGo Wasm SDK（ABI v1）

`myblog.go` 提供 `alloc`、`Packed`、`Input`、审计/存储/只读渲染数据/受控 HTTP/时钟宿主包装与 JSON 转义；示例在 `examples/hello-world`。只面向 `wasm-unknown`，不申请 WASI 导入。

## 构建

工具链：TinyGo 0.45.0+（本仓库产物由 Windows amd64 v0.45.0 构建）、Go 1.22+，以及 TinyGo 调用所需的 `wasm-opt`。

```powershell
$env:TINYGOROOT = 'C:\path\to\tinygo'
$env:WASMOPT = 'C:\path\to\wasm-opt.exe' # 或本仓库 sdk/assemblyscript 安装后的 node_modules\.bin\wasm-opt.cmd
./sdk/tinygo/build.ps1
```

TinyGo 0.45.0 的 `wasm-unknown` 目标在 `-buildmode=c-shared -scheduler=none` 下，`src/runtime/runtime_wasmentry.go` 的 `wasmEntryReactor` 仍保留一个不会执行的 `go func() { initAll() }`，导致裸 wasm 编译器报 `attempted to start a goroutine without a scheduler`。仓库附带的 `hello-world-tinygo/plugin.wasm` 是由本地工具链版本把该 reactor 分支直接改为顺序 `initAll()` 后构建（并剥离调试/优化），生成的标准 `_initialize`/`alloc`/`hook_front_footer` 导出由真实 `internal/wasm` 测试验证，不修改运行时安全策略、不携带 WASI。若你的 TinyGo 是未修复版本，请使用已修复的上游构建，或在**你自己的工具链副本**中做同样调整；服务端运行现成产物不需要 TinyGo。

注意：默认 `-buildmode=default` 导出 `_start` 命令入口而不是 reactor `_initialize`，本服务运行时不会调用 `_start`；必须用 `c-shared` 并产出 `_initialize`。升级 TinyGo 后请重新运行 `go test ./internal/wasm -run TestTinyGoAndRustHelloWorldArtifacts` 验证 ABI。
