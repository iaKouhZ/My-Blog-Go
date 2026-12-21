package markdown

import (
	"strings"
)

// normalizeNewlines 与 PHP 入口一致，先统一 CRLF/CR 为 LF，简化所有行级规则和段内换行输出。
func normalizeNewlines(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

// protectInlinePipes 在 goldmark 解析前，把行内代码与行内公式中的 '|' 替换为本次渲染独有的随机占位串。
// 原因：GFM 表格按列切分发生在行内解析之前，公式 $\left|x\right|$ 或代码 `a|b` 里的竖线会被误当列分隔符；
// PHP 是在 splitTableRow 中先暂存这些片段再切分，这里用不可从正文伪造的占位符达到同样效果，
// 渲染结束后统一还原为 '|'（代码文本与 TeX 文本的最终字节不变）。
//
// 扫描规则与 inlineMathParser / goldmark 代码跨度保持一致：反引号串先整体跳过，因此代码中的 $ 不参与公式匹配；
// 以 $ 开头且满足 PHP INLINE_MATH_PATTERN 的片段整体跳过；反斜杠转义的 \$、$$、未闭合公式与普通文本原样保留。
func protectInlinePipes(src, token string) string {
	if !strings.ContainsRune(src, '|') {
		return src
	}
	var b strings.Builder
	b.Grow(len(src) + 32)
	for i := 0; i < len(src); {
		c := src[i]
		if c == '`' {
			n := 0
			for i+n < len(src) && src[i+n] == '`' {
				n++
			}
			closeAt := -1
			for j := i + n; j < len(src); {
				if src[j] != '`' {
					j++
					continue
				}
				m := 0
				for j+m < len(src) && src[j+m] == '`' {
					m++
				}
				if m == n {
					closeAt = j
					break
				}
				j += m
			}
			if closeAt < 0 {
				b.WriteString(src[i : i+n])
				i += n
				continue
			}
			b.WriteString(src[i : i+n])
			writePipesReplaced(&b, src[i+n:closeAt], token)
			b.WriteString(src[closeAt : closeAt+n])
			i = closeAt + n
			continue
		}
		if c == '$' {
			if end, ok := matchInlineMathAt(src, i); ok {
				b.WriteByte('$')
				writePipesReplaced(&b, src[i+1:end], token)
				b.WriteByte('$')
				i = end + 1
				continue
			}
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

func writePipesReplaced(b *strings.Builder, content, token string) {
	for i := 0; i < len(content); i++ {
		if content[i] == '|' {
			b.WriteString(token)
			continue
		}
		b.WriteByte(content[i])
	}
}

// matchInlineMathAt 在 src[i]=='$' 处尝试匹配一个行内公式，返回闭合 $ 的下标与是否命中。
// 规则逐条对应 PHP：开头 $ 不能前置 $ 或反斜杠；内容非空、不含未转义 $、不跨行；
// 转义对为反斜杠加任意非换行字符；闭合 $ 后不能紧跟 $。
func matchInlineMathAt(src string, i int) (int, bool) {
	if i >= len(src) || src[i] != '$' {
		return 0, false
	}
	if i > 0 && (src[i-1] == '$' || src[i-1] == '\\') {
		return 0, false
	}
	lineEnd := strings.IndexByte(src[i:], '\n')
	if lineEnd < 0 {
		lineEnd = len(src)
	} else {
		lineEnd += i
	}
	if i+1 >= lineEnd || src[i+1] == '$' {
		return 0, false
	}
	for j := i + 1; j < lineEnd; {
		c := src[j]
		if c == '\\' {
			if j+1 >= lineEnd {
				return 0, false
			}
			j += 2
			continue
		}
		if c == '$' {
			if j+1 < lineEnd && src[j+1] == '$' {
				return 0, false
			}
			if j == i+1 {
				return 0, false
			}
			return j, true
		}
		j++
	}
	return 0, false
}

// splitQuotePrefix 按 PHP 引用正则 ^>\s?(.*) 的递归剥离方式计算引用深度：
// 每个 '>' 后最多吞掉一个空格/制表符；多余缩进属于内容，不能再形成下一层引用。
func splitQuotePrefix(line string) (depth int, rest string) {
	pos := 0
	for pos < len(line) && line[pos] == '>' {
		pos++
		depth++
		if pos < len(line) && (line[pos] == ' ' || line[pos] == '\t') {
			pos++
		}
	}
	return depth, line[pos:]
}

// stripQuoteLevels 只剥离指定层数的引用前缀，用于识别围栏代码块内部行（此时多余的 '>' 是代码内容）。
func stripQuoteLevels(line string, depth int) (rest string, ok bool) {
	pos := 0
	for level := 0; level < depth; level++ {
		if pos >= len(line) || line[pos] != '>' {
			return "", false
		}
		pos++
		if pos < len(line) && (line[pos] == ' ' || line[pos] == '\t') {
			pos++
		}
	}
	return line[pos:], true
}

type fenceState struct {
	char   byte
	length int
	depth  int
}

// parseOpeningFence 判断去掉全部引用前缀后的行是否是围栏代码块起始行（CommonMark：最多 3 个前导空格、至少 3 个 ` 或 ~）。
func parseOpeningFence(rest string) *fenceState {
	i := 0
	for i < len(rest) && i < 4 && rest[i] == ' ' {
		i++
	}
	if i > 3 || i >= len(rest) {
		return nil
	}
	c := rest[i]
	if c != '`' && c != '~' {
		return nil
	}
	j := i
	for j < len(rest) && rest[j] == c {
		j++
	}
	n := j - i
	if n < 3 {
		return nil
	}
	tail := rest[j:]
	// 反引号围栏的 info string 不能再含反引号，否则不是围栏。
	if c == '`' && strings.ContainsRune(tail, '`') {
		return nil
	}
	return &fenceState{char: c, length: n}
}

func isClosingFence(rest string, f *fenceState) bool {
	s := rest
	if n := len(s); n > 0 && s[n-1] == '\n' {
		s = s[:n-1]
	}
	if n := len(s); n > 0 && s[n-1] == '\r' {
		s = s[:n-1]
	}
	i := 0
	for i < len(s) && i < 3 && s[i] == ' ' {
		i++
	}
	if i >= len(s) || s[i] != f.char {
		return false
	}
	j := i
	for j < len(s) && s[j] == f.char {
		j++
	}
	if j-i < f.length {
		return false
	}
	return strings.TrimSpace(s[j:]) == ""
}

// normalizeLazyQuotes 消除 goldmark（CommonMark）的懒惰续行，使引用/callout 边界与 PHP 的逐行规则一致。
// PHP 不会把缺少 '>' 的下一行续进引用段落：引用深度下降时应关闭内层容器，同时让外层容器继续。
// 做法是在深度下降的前一行后插入一条“新深度”的空引用行（深度 0 时是真正的空行）：
//   - '> a' 后接 'b'（1→0）插入空行：引用结束，b 成为引用外段落；
//   - '> > q' 后接 '> back'（2→1）插入 '>'：内层引用关闭，外层引用继续解析 back；
//   - callout 内嵌套引用结束后回到外层正文同理。
//
// 围栏代码块（含引用内部的围栏）内容不做插入，避免篡改代码文本；空行本身已是天然分隔，不重复插入。
func normalizeLazyQuotes(src string) string {
	lines := strings.Split(src, "\n")
	out := make([]string, 0, len(lines)+4)
	var fence *fenceState
	prevNonBlank := false
	prevDepth := 0
	for _, line := range lines {
		if fence != nil {
			rest, ok := stripQuoteLevels(line, fence.depth)
			if ok {
				if isClosingFence(rest, fence) {
					out = append(out, line)
					prevNonBlank = true
					prevDepth = fence.depth
					fence = nil
				} else {
					out = append(out, line)
				}
				continue
			}
			// 缺少必需的引用前缀说明外层容器已经结束，围栏随之隐式关闭；按普通行继续处理。
			prevNonBlank = true
			prevDepth = fence.depth
			fence = nil
		}
		depth, rest := splitQuotePrefix(line)
		if strings.TrimSpace(line) == "" {
			out = append(out, line)
			prevNonBlank = false
			continue
		}
		if prevNonBlank && depth < prevDepth {
			if depth > 0 {
				out = append(out, strings.Repeat(">", depth))
			} else {
				out = append(out, "")
			}
		}
		out = append(out, line)
		prevNonBlank = true
		prevDepth = depth
		if f := parseOpeningFence(rest); f != nil {
			f.depth = depth
			fence = f
		}
	}
	return strings.Join(out, "\n")
}
