// TinyGo L3 Wasm hello-world：零能力，仅返回经内核统一消毒的静态问候 HTML。
package main

import (
	"strings"

	sdk "myblog-sdk-tinygo"
)

const (
	// 输入整体作为字符串简单查找站点名的保守示例：只读取固定长度前缀避免编码/解析依赖。
	prefix = `{"site_name":"`
)

//go:wasmexport hook_front_footer
func hookFrontFooter(inputPtr, inputLen uint32) uint64 {
	site := "My-Blog"
	if raw := string(sdk.Input(inputPtr, inputLen)); raw != "" {
		if idx := strings.Index(raw, prefix); idx >= 0 {
			rest := raw[idx+len(prefix):]
			if end := strings.IndexByte(rest, '"'); end > 0 && end <= 64 {
				site = rest[:end]
				// 输入来自宿主 JSON；HTML 转义由下方模板完成。
				site = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(site)
			}
		}
	}
	html := `<div class="wasm-hello tinygo"><p>Hello from TinyGo Wasm!</p><p>` + site + `</p></div>`
	out := `{"html":` + sdk.JSONQuote(html) + `}`
	return sdk.Packed([]byte(out))
}

func main() {}
