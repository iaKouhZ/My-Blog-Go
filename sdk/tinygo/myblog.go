// Package myblogsdk 是 My-Blog Wasm JSON-over-linear-memory ABI v1 的 TinyGo 绑定。
// 仅支持 bare wasm-unknown 目标；所有能力均经 env 白名单宿主函数并受运行时授权约束。
package myblogsdk

import "unsafe"

//go:wasmimport env log_write
func hostLogWrite(actionPtr, actionLen, resultPtr, resultLen, detailPtr, detailLen uint32) int32

//go:wasmimport env storage_get
func hostStorageGet(keyPtr, keyLen, outPtr, outMax uint32) int32

//go:wasmimport env storage_set
func hostStorageSet(keyPtr, keyLen, valPtr, valLen uint32) int32

//go:wasmimport env render_data_get
func hostRenderDataGet(namePtr, nameLen, outPtr, outMax uint32) int32

//go:wasmimport env http_fetch
func hostHTTPFetch(reqPtr, reqLen, respPtr, respMax uint32) int32

//go:wasmimport env time_now
func hostTimeNow() int64

var live [][]byte

// Bytes 返回字符串在线性内存中的只读字节视图；无需终止 NUL。
func Bytes(s string) []byte { return []byte(s) }

//go:wasmexport alloc
func alloc(size uint32) uint32 {
	if size == 0 || size > 4<<20 {
		return 0
	}
	buf := make([]byte, size)
	live = append(live, buf)
	return uint32(uintptr(unsafe.Pointer(&buf[0])))
}

// Packed 把 (ptr,len) 打包为 ABI v1 的 i64 返回值。
func Packed(data []byte) uint64 {
	if len(data) == 0 {
		return 0
	}
	live = append(live, data)
	return uint64(uintptr(unsafe.Pointer(&data[0]))) | uint64(len(data))<<32
}

// Input 返回宿主写入 alloc 缓冲区的输入 JSON 字节；用于需要读取上下文/参数的模块。
func Input(ptr, length uint32) []byte {
	if ptr == 0 || length == 0 || length > 4<<20 {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(uintptr(ptr))), length)
}

// Log 写统一脱敏审计。
func Log(action, result, detail string) bool {
	return HostLogWrite([]byte(action), []byte(result), []byte(detail))
}

// HostLogWrite 是底层字节版本，供不想分配字符串的模块使用。
func HostLogWrite(action, result, detail []byte) bool {
	rc := hostLogWrite(
		ptrOf(action), uint32(len(action)), ptrOf(result), uint32(len(result)), ptrOf(detail), uint32(len(detail)),
	)
	return rc == 0
}

func ptrOf(b []byte) uint32 {
	if len(b) == 0 {
		return 0
	}
	live = append(live, b)
	return uint32(uintptr(unsafe.Pointer(&b[0])))
}

// StorageGet 读取插件专属安全命名空间；未找到/拒绝返回 false。
func StorageGet(key string) (string, bool) {
	kb := []byte(key)
	out := make([]byte, 4096)
	op := uint32(uintptr(unsafe.Pointer(&out[0])))
	// host 写入需保持 out 生命周期；append 到 live 不改变 backing array 地址。
	live = append(live, out)
	rc := hostStorageGet(ptrOf(kb), uint32(len(kb)), op, uint32(len(out)))
	if rc < 0 {
		return "", false
	}
	return string(out[:rc]), true
}

// StorageSet 写入 ≤4096 字节 UTF-8 值。
func StorageSet(key, value string) bool {
	kb, vb := []byte(key), []byte(value)
	if len(kb) < 1 || len(kb) > 64 || len(vb) > 4096 {
		return false
	}
	return hostStorageSet(ptrOf(kb), uint32(len(kb)), ptrOf(vb), uint32(len(vb))) == 0
}

// RenderData 读取白名单只读上下文值。
func RenderData(name string) (string, bool) {
	nb := []byte(name)
	out := make([]byte, 4096)
	live = append(live, out)
	rc := hostRenderDataGet(ptrOf(nb), uint32(len(nb)), uint32(uintptr(unsafe.Pointer(&out[0]))), uint32(len(out)))
	if rc <= 0 {
		return "", false
	}
	return string(out[:rc]), true
}

// TimeNow 返回只读 UTC Unix 秒；未授权为 0。
func TimeNow() int64 { return hostTimeNow() }

// HTTPFetch 发起受控 GET/POST HTTPS 请求；headers 必须为 JSON 对象（缺省 "{}"），返回宿主响应 JSON。
// 调用方仍需自行解析 {"status":...,"headers":{...},"body":"..."}；负返回码代表拒绝/失败/缓冲区不足。
func HTTPFetch(url, method, headers, body string) ([]byte, int32) {
	if method == "" {
		method = "GET"
	}
	if headers == "" {
		headers = "{}"
	}
	req := []byte(`{"url":` + JSONQuote(url) + `,"method":` + JSONQuote(method) + `,"headers":` + headers + `,"body":` + JSONQuote(body) + `}`)
	resp := make([]byte, 262144)
	live = append(live, resp)
	rc := hostHTTPFetch(ptrOf(req), uint32(len(req)), uint32(uintptr(unsafe.Pointer(&resp[0]))), uint32(len(resp)))
	if rc < 0 {
		return nil, rc
	}
	return resp[:rc], 0
}

// JSONQuote 将字符串转义为带引号的 JSON 字符串字面量（含控制字符/引号/反斜杠）。
func JSONQuote(s string) string {
	const hex = "0123456789abcdef"
	out := make([]byte, 0, len(s)+2)
	out = append(out, '"')
	for _, r := range s {
		switch r {
		case '"':
			out = append(out, `\"`...)
		case '\\':
			out = append(out, `\\`...)
		case '\n':
			out = append(out, `\n`...)
		case '\r':
			out = append(out, `\r`...)
		case '\t':
			out = append(out, `\t`...)
		default:
			if r < 0x20 {
				out = append(out, `\u00`...)
				out = append(out, hex[(r>>4)&0xf], hex[r&0xf])
			} else if r == 0x2028 {
				out = append(out, `\u2028`...)
			} else if r == 0x2029 {
				out = append(out, `\u2029`...)
			} else {
				out = append(out, string(r)...)
			}
		}
	}
	return string(append(out, '"'))
}
