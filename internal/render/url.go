package render

import (
	"html"
	"regexp"
	"strings"
)

var (
	urlSchemeRE = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*:`)
	httpURLRE   = regexp.MustCompile(`(?i)^https?://`)
)

// percentDecodeOnce 等价于 PHP rawurldecode：只还原 %XX，不把 '+' 当作空格，非法序列原样保留。
func percentDecodeOnce(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHexDigit(s[i+1]) && isHexDigit(s[i+2]) {
			b.WriteByte(fromHex(s[i+1])<<4 | fromHex(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func fromHex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// decodeRepeated 多轮解码，孤立百分号保持原样，最多四轮以限制嵌套编码开销。
func decodeRepeated(s string, rounds int) string {
	for i := 0; i < rounds; i++ {
		decoded := percentDecodeOnce(s)
		if decoded == s {
			break
		}
		s = decoded
	}
	return s
}

// stripControlAndSpace 按字节剔除 C0 控制字符、空格与 DEL，模拟浏览器解析 URL 前的规范化。
func stripControlAndSpace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// urlProbe 把属性值规整成协议判定用的探测串。
// 先做一次 HTML 实体解码，再做最多四轮百分号解码并移除空白/控制字符；
// slash 为真时再把反斜杠归一为斜杠，用于识别浏览器会当成外链的伪装地址。
func urlProbe(raw string, slash bool) string {
	s := html.UnescapeString(raw)
	s = decodeRepeated(s, 4)
	s = stripControlAndSpace(s)
	if slash {
		s = strings.ReplaceAll(s, "\\", "/")
	}
	return s
}

func safeProbe(probe string) bool {
	if probe == "" {
		return false
	}
	lower := strings.ToLower(probe)
	if strings.HasPrefix(lower, "javascript:") ||
		strings.HasPrefix(lower, "data:") ||
		strings.HasPrefix(lower, "vbscript:") {
		return false
	}
	// 带协议名的地址只允许 http(s)://；其余形态按相对地址放行。
	if urlSchemeRE.MatchString(probe) {
		return httpURLRE.MatchString(probe)
	}
	return true
}

// IsSafeURL 报告原始地址是否仅指向相对路径或 http(s):// 绝对地址。
// 判定前模拟浏览器做实体解码、最多四轮百分号解码并剔除空白/C0 控制字符/DEL，
// 阻止 " javascript:"、"%20javascript:"、"java\tscript:"、"java%0ascript:" 等变体绕过。
// 空地址、data:、vbscript: 与非 http(s) 协议一律视为不安全；该函数只做判定，不改写地址。
func IsSafeURL(raw string) bool {
	return safeProbe(urlProbe(raw, false))
}

// IsExternalImageURL 报告图片地址是否属于外链（带协议的绝对地址或协议相对 // 地址）。
// 按 PHP cleanThemeImage 的规则先解码、剔除空白与控制字符，再把反斜杠归一为斜杠，
// 防止 "%2f%2fhost" 或 "\\\\host\\x" 被伪装成本地图片绕过外链白名单。
// 本函数不判断地址本身是否安全，调用方应同时要求 IsSafeURL 为真；data:/javascript: 等会返回 true 但已由 IsSafeURL 拒绝。
func IsExternalImageURL(raw string) bool {
	probe := urlProbe(raw, true)
	if probe == "" {
		return false
	}
	if strings.HasPrefix(probe, "//") {
		return true
	}
	return urlSchemeRE.MatchString(probe)
}
