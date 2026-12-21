//go:build race

package app

import (
	"myblog/internal/lua"
	"myblog/internal/wasm"
)

// 竞态检测插桩显著放慢每次 Lua/Wasm 调用；仅 -race 测试构建采用公开上限，仍不突破沙箱硬限额。
var runtimeLuaTimeout = lua.MaxTimeout
var runtimeWasmTimeout = wasm.MaxCallTimeout
var runtimeWasmNetworkTimeout = wasm.MaxNetworkTimeout
