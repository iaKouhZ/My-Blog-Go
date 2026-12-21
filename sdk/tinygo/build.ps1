# TinyGo SDK 示例构建脚本（Windows PowerShell）。需要 TinyGo 0.45+、Go 1.22+ 与可执行的 wasm-opt。
# 用法：
#   $env:TINYGOROOT = 'C:\path\to\tinygo'
#   $env:WASMOPT = 'C:\path\to\wasm-opt.exe'   # 可为原生 Binaryen，或 SDK 开发机上的 Emscripten 包装
#   ./build.ps1
#   若 TinyGo 0.45.0 的 wasm-unknown/c-shared 组合报 runtime_wasmentry.go:42 goroutine 错误，
#   请升级 TinyGo 修复版，或按 sdk/tinygo/README.md 的说明应用本地工具链补丁后构建。
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Resolve-Path (Join-Path $root '..\..')
New-Item -ItemType Directory -Force (Join-Path $root 'build') | Out-Null
& tinygo build -target=wasm-unknown -buildmode=c-shared -scheduler=none -opt=z `
  -o (Join-Path $root 'build\hello-world.wasm') (Join-Path $root 'examples\hello-world')
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Copy-Item (Join-Path $root 'build\hello-world.wasm') (Join-Path $repoRoot 'plugins\hello-world-tinygo\plugin.wasm') -Force
Write-Host 'TinyGo hello-world built.'
