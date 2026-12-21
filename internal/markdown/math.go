package markdown

import (
	"bytes"

	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/renderer"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

// 公式在服务端只做占位保护并输出转义后的 TeX 文本，真正的 KaTeX 渲染由浏览器端完成。
// 这样既避免在服务端执行 LaTeX，也让公式内容始终以文本形式经过最终消毒出口。

// inlineMathNode 表示行内公式 $...$，Tex 保存不含两侧美元符的原始 TeX 内容（已复制，脱离源缓冲生命周期）。
type inlineMathNode struct {
	ast.BaseInline
	Tex []byte
}

var kindInlineMath = ast.NewNodeKind("InlineMath")

func (n *inlineMathNode) Kind() ast.NodeKind { return kindInlineMath }

func (n *inlineMathNode) Dump(source []byte, level int) {
	ast.DumpHelper(n, source, level, map[string]string{"Tex": string(n.Tex)}, nil)
}

// inlineMathParser 实现与 PHP INLINE_MATH_PATTERN 相同的关键约束：
//   - 开头 $ 前一字节不能是 $ 或反斜杠（防止 $$ 与 \$ 被当作公式开头）；
//   - 内容不能为空，不能跨行，不能含未转义的 $；反斜杠可转义其后任意非换行字符（含 \$）；
//   - 结尾 $ 后不能紧跟另一个 $（$$ 留给块级公式或普通文本）。
//
// 代码跨度由优先级更高的 goldmark CodeSpan 解析器先行消费，因此反引号里的 $ 不会进入本解析器。
type inlineMathParser struct{}

func (p *inlineMathParser) Trigger() []byte { return []byte{'$'} }

func (p *inlineMathParser) Parse(parent ast.Node, block text.Reader, pc parser.Context) ast.Node {
	if before := block.PrecendingCharacter(); before == '$' || before == '\\' {
		return nil
	}
	line, _ := block.PeekLine()
	if len(line) < 3 || line[0] != '$' || line[1] == '$' {
		return nil
	}
	for j := 1; j < len(line); {
		c := line[j]
		if c == '\n' {
			break
		}
		if c == '\\' {
			// PHP 的 (?:\\[^\n]|...) 要求反斜杠后必须还有一个非换行字符。
			if j+1 >= len(line) || line[j+1] == '\n' {
				return nil
			}
			j += 2
			continue
		}
		if c == '$' {
			if j+1 < len(line) && line[j+1] == '$' {
				return nil
			}
			if j == 1 {
				return nil
			}
			tex := append([]byte(nil), line[1:j]...)
			block.Advance(j + 1)
			return &inlineMathNode{Tex: tex}
		}
		j++
	}
	return nil
}

func renderInlineMath(w util.BufWriter, source []byte, node ast.Node, entering bool) (ast.WalkStatus, error) {
	if !entering {
		return ast.WalkContinue, nil
	}
	n, ok := node.(*inlineMathNode)
	if !ok {
		return ast.WalkContinue, nil
	}
	parts := [][]byte{[]byte(`<span class="tex-inline">`), util.EscapeHTML(n.Tex), []byte(`</span>`)}
	for _, part := range parts {
		if _, err := w.Write(part); err != nil {
			return ast.WalkContinue, err
		}
	}
	return ast.WalkSkipChildren, nil
}

// mathBlockNode 表示块级公式 $$...$$；Lines 保存从起始行到闭合行的源片段，供渲染阶段提取 TeX 与未闭合降级使用。
type mathBlockNode struct {
	ast.BaseBlock
	closed      bool
	trailing    text.Segment
	hasTrailing bool
}

var kindMathBlock = ast.NewNodeKind("MathBlock")

func (n *mathBlockNode) Kind() ast.NodeKind { return kindMathBlock }

func (n *mathBlockNode) Dump(source []byte, level int) {
	ast.DumpHelper(n, source, level, map[string]string{
		"Closed":      boolString(n.closed),
		"HasTrailing": boolString(n.hasTrailing),
	}, nil)
}

func boolString(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

// mathBlockParser 是块级容器无关的公式解析器，触发字符为 '$'。
// 它复刻 PHP：起始行匹配 ^\s*\$\$，此后逐行收集（包括空行与引用内容），
// 直到某行出现第一个 $$ 为止；同行闭合后的非空尾文会作为紧随其后的段落重新进入行内解析。
// 若直到所在容器结束都未闭合，Close 会把已收集的行降级为普通段落，避免吞掉正文。
type mathBlockParser struct{}

func (p *mathBlockParser) Trigger() []byte { return []byte{'$'} }

func (p *mathBlockParser) CanInterruptParagraph() bool { return true }

// CanAcceptIndentedLine 为真：PHP 用 \s* 允许任意缩进后的 $$ 作为块级公式。
func (p *mathBlockParser) CanAcceptIndentedLine() bool { return true }

func (p *mathBlockParser) Open(parent ast.Node, reader text.Reader, pc parser.Context) (ast.Node, parser.State) {
	line, segment := reader.PeekLine()
	pos := pc.BlockOffset()
	if pos < 0 || pos+1 >= len(line) || line[pos] != '$' || line[pos+1] != '$' {
		return nil, parser.NoChildren
	}
	node := &mathBlockNode{}
	node.Lines().Append(segment)
	rest := line[pos+2:]
	if idx := bytes.Index(rest, []byte("$$")); idx >= 0 {
		node.closed = true
		node.setTrailing(segment, line, pos+2+idx+2, reader.Source())
	}
	// 与围栏代码块一致：Open 不推进 reader，parseBlocks 会在 openBlocks 返回后统一 AdvanceLine。
	return node, parser.NoChildren
}

func (p *mathBlockParser) Continue(node ast.Node, reader text.Reader, pc parser.Context) parser.State {
	n, ok := node.(*mathBlockNode)
	if !ok {
		return parser.Close
	}
	if n.closed {
		// 起始行已闭合：不消费下一行，让引擎把该行当作父容器里的新块解析。
		return parser.Close
	}
	line, segment := reader.PeekLine()
	if line == nil {
		return parser.Close
	}
	n.Lines().Append(segment)
	if idx := bytes.Index(line, []byte("$$")); idx >= 0 {
		n.closed = true
		n.setTrailing(segment, line, idx+2, reader.Source())
		// 叶子块返回 Close 前必须吃掉闭合行（保留换行），否则引擎会把闭合行剩余内容当成新的段落。
		consumeMathLine(reader, line)
		return parser.Close
	}
	return parser.Continue | parser.NoChildren
}

func consumeMathLine(reader text.Reader, line []byte) {
	n := len(line)
	if n > 0 && line[n-1] == '\n' {
		n--
	}
	if n > 0 {
		reader.Advance(n)
	}
}

// setTrailing 从行值 offset 处截取向右直到行尾的片段，去掉首尾空白后保存为闭合 $$ 后的尾文。
func (n *mathBlockNode) setTrailing(segment text.Segment, line []byte, offset int, source []byte) {
	if offset < 0 || offset > len(line) {
		return
	}
	start := segment.Start + offset - segment.Padding
	if start < segment.Start {
		start = segment.Start
	}
	if start >= segment.Stop {
		return
	}
	seg := text.NewSegment(start, segment.Stop)
	seg = seg.TrimLeftSpace(source)
	seg = seg.TrimRightSpace(source)
	if seg.IsEmpty() {
		return
	}
	n.trailing = seg
	n.hasTrailing = true
}

func (p *mathBlockParser) Close(node ast.Node, reader text.Reader, pc parser.Context) {
	n, ok := node.(*mathBlockNode)
	if !ok {
		return
	}
	parent := n.Parent()
	if parent == nil {
		return
	}
	source := reader.Source()
	if n.closed {
		if n.hasTrailing {
			para := ast.NewParagraph()
			para.Lines().Append(n.trailing)
			parent.InsertAfter(parent, n, para)
		}
		return
	}
	// 未闭合：PHP 会把它当普通段落。这里按空行切分为普通 Paragraph 节点替换公式块，
	// 之后仍会经过 goldmark 的行内解析；仅在未闭合的异常输入下会失去块级结构（如表格）识别。
	var paras []*ast.Paragraph
	var current *ast.Paragraph
	lines := n.Lines()
	for i := 0; i < lines.Len(); i++ {
		seg := lines.At(i)
		seg = seg.TrimLeftSpace(source)
		if isBlankLine(seg.Value(source)) {
			current = nil
			continue
		}
		if current == nil {
			current = ast.NewParagraph()
			paras = append(paras, current)
		}
		current.Lines().Append(seg)
	}
	for _, para := range paras {
		if l := para.Lines(); l.Len() > 0 {
			last := l.At(l.Len() - 1)
			l.Set(l.Len()-1, last.TrimRightSpace(source))
		}
		parent.InsertBefore(parent, n, para)
	}
	parent.RemoveChild(parent, n)
}

// mathBlockTex 从收集到的行片段中提取起始 $$ 之后、第一个闭合 $$ 之前的原始 TeX 文本。
func mathBlockTex(n *mathBlockNode, source []byte) []byte {
	lines := n.Lines()
	if lines.Len() == 0 {
		return nil
	}
	firstSeg := lines.At(0)
	first := firstSeg.Value(source)
	open := bytes.Index(first, []byte("$$"))
	if open < 0 {
		return nil
	}
	var buf bytes.Buffer
	buf.Write(first[open+2:])
	for i := 1; i < lines.Len(); i++ {
		seg := lines.At(i)
		buf.Write(seg.Value(source))
	}
	data := buf.Bytes()
	if end := bytes.Index(data, []byte("$$")); end >= 0 {
		return data[:end]
	}
	return data
}

func renderMathBlock(w util.BufWriter, source []byte, node ast.Node, entering bool) (ast.WalkStatus, error) {
	if !entering {
		return ast.WalkContinue, nil
	}
	n, ok := node.(*mathBlockNode)
	if !ok {
		return ast.WalkContinue, nil
	}
	parts := [][]byte{[]byte(`<div class="tex-block">`), util.EscapeHTML(mathBlockTex(n, source)), []byte(`</div>`)}
	for _, part := range parts {
		if _, err := w.Write(part); err != nil {
			return ast.WalkContinue, err
		}
	}
	return ast.WalkSkipChildren, nil
}

// 静态断言：自定义渲染函数签名必须符合 goldmark NodeRendererFunc 约定。
var (
	_ renderer.NodeRendererFunc = renderInlineMath
	_ renderer.NodeRendererFunc = renderMathBlock
)
