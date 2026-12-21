# Rust SDK 示例构建脚本（Windows PowerShell）。需要 rustup 与 wasm32-unknown-unknown target。
# 用法： rustup target add wasm32-unknown-unknown; ./build.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Resolve-Path (Join-Path $root '..\..')
Push-Location $root
try {
  & cargo build --locked --target wasm32-unknown-unknown --release
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  Copy-Item (Join-Path $root 'target\wasm32-unknown-unknown\release\myblog_wasm_hello_world.wasm') (Join-Path $repoRoot 'plugins\hello-world-rust\plugin.wasm') -Force
  Write-Host 'Rust hello-world built.'
} finally {
  Pop-Location
}
