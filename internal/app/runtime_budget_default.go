//go:build !race

package app

import (
	"myblog/internal/lua"
	"myblog/internal/wasm"
)

// 生产构建保持文档声明的默认单次预算；-race 构建采用允许上限补偿插桩开销。
// 集成测试可在自身范围内临时覆盖为公开上限，避免时序波动误报，不改产品默认值。
var runtimeLuaTimeout = lua.DefaultTimeout
var runtimeWasmTimeout = wasm.DefaultCallTimeout
var runtimeWasmNetworkTimeout = wasm.DefaultNetworkTimeout
