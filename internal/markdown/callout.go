package markdown

import (
	"bytes"
	"strings"

	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/renderer"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

// CalloutDef 描述一种 Obsidian 风格 callout 的别名与默认标题信息。
// 规范类型名必须匹配 ^[a-z][a-z0-9-]*$（比较前统一转小写）；Aliases 中不合法的名称会被忽略。
type CalloutDef struct {
	// Aliases 是映射到该规范类型的别名（大小写不敏感，需匹配 ^[a-z][a-z0-9-]*$）。
	Aliases []string
	// TitleKey 是默认标题的本地化语言键；为空时使用 theme.callout.<canonical>。
	TitleKey string
	// TitleDefault 是本地化回调缺失时的中文兜底标题；为空时使用规范类型名。
	TitleDefault string
}

// DefaultCalloutDefs 返回 PHP 版内置的 13 种 callout 类型定义的独立副本，调用方可安全修改。
// 类型顺序：note, abstract(summary/tldr), info, todo, tip(hint/important), success(check/done),
// question(help/faq), warning(caution/attention), failure(fail/missing), danger(error), bug, example, quote(cite)。
func DefaultCalloutDefs() map[string]CalloutDef {
	return map[string]CalloutDef{
		"note":     {TitleKey: "theme.callout.note", TitleDefault: "笔记"},
		"abstract": {Aliases: []string{"summary", "tldr"}, TitleKey: "theme.callout.abstract", TitleDefault: "摘要"},
		"info":     {TitleKey: "theme.callout.info", TitleDefault: "信息"},
		"todo":     {TitleKey: "theme.callout.todo", TitleDefault: "待办"},
		"tip":      {Aliases: []string{"hint", "important"}, TitleKey: "theme.callout.tip", TitleDefault: "提示"},
		"success":  {Aliases: []string{"check", "done"}, TitleKey: "theme.callout.success", TitleDefault: "成功"},
		"question": {Aliases: []string{"help", "faq"}, TitleKey: "theme.callout.question", TitleDefault: "问题"},
		"warning":  {Aliases: []string{"caution", "attention"}, TitleKey: "theme.callout.warning", TitleDefault: "注意"},
		"failure":  {Aliases: []string{"fail", "missing"}, TitleKey: "theme.callout.failure", TitleDefault: "失败"},
		"danger":   {Aliases: []string{"error"}, TitleKey: "theme.callout.danger", TitleDefault: "危险"},
		"bug":      {TitleKey: "theme.callout.bug", TitleDefault: "缺陷"},
		"example":  {TitleKey: "theme.callout.example", TitleDefault: "示例"},
		"quote":    {Aliases: []string{"cite"}, TitleKey: "theme.callout.quote", TitleDefault: "引述"},
	}
}

type calloutMeta struct {
	titleKey     string
	titleDefault string
}

// calloutTable 是归一化后的白名单映射：类型名最终会写进 class 属性，因此任何标识符都必须先经此表校验。
type calloutTable struct {
	alias map[string]string
	meta  map[string]calloutMeta
}

func isCalloutName(s string) bool {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

// buildCalloutTable 复刻 PHP calloutTypes() 的过滤与兜底语义：先让可选过滤器修改定义副本，
// 再按名称排序逐个归一化，丢弃非法类型名/别名，最后保证 note 始终可作为未知类型的降级目标。
func buildCalloutTable(filter func(map[string]CalloutDef) map[string]CalloutDef) *calloutTable {
	defs := DefaultCalloutDefs()
	if filter != nil {
		if filtered := runCalloutFilter(filter, defs); filtered != nil {
			defs = filtered
		}
	}
	names := make([]string, 0, len(defs))
	for name := range defs {
		names = append(names, name)
	}
	sortStrings(names)

	table := &calloutTable{alias: make(map[string]string), meta: make(map[string]calloutMeta)}
	for _, rawName := range names {
		name := strings.ToLower(rawName)
		if !isCalloutName(name) {
			continue
		}
		def := defs[rawName]
		meta := calloutMeta{titleKey: def.TitleKey, titleDefault: def.TitleDefault}
		if meta.titleKey == "" {
			meta.titleKey = "theme.callout." + name
		}
		if meta.titleDefault == "" {
			meta.titleDefault = name
		}
		table.meta[name] = meta
		table.alias[name] = name
		for _, alias := range def.Aliases {
			alias = strings.ToLower(alias)
			if isCalloutName(alias) {
				table.alias[alias] = name
			}
		}
	}
	if _, ok := table.meta["note"]; !ok {
		table.meta["note"] = calloutMeta{titleKey: "theme.callout.note", titleDefault: "笔记"}
		table.alias["note"] = "note"
	}
	return table
}

// runCalloutFilter 隔离插件过滤器的 panic；异常时丢弃其改动并使用全新内置定义，避免渲染器初始化卡死。
func runCalloutFilter(filter func(map[string]CalloutDef) map[string]CalloutDef, defs map[string]CalloutDef) (out map[string]CalloutDef) {
	defer func() {
		if recover() != nil {
			out = DefaultCalloutDefs()
		}
	}()
	return filter(defs)
}

// sortStrings 是仅在本包使用的小型升序排序，避免为了一个简单排序引入额外抽象。
func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}

func (t *calloutTable) resolve(name string) (canonical, titleKey, titleDefault string) {
	if canonical, ok := t.alias[name]; ok {
		if meta, ok := t.meta[canonical]; ok {
			return canonical, meta.titleKey, meta.titleDefault
		}
	}
	if meta, ok := t.meta["note"]; ok {
		return "note", meta.titleKey, meta.titleDefault
	}
	return "note", "theme.callout.note", "笔记"
}

type calloutOpen struct {
	typ          string
	title        string
	titleKey     string
	titleDefault string
}

// parseOpenLine 按 PHP 的 ^>\s*\[!([a-zA-Z][a-zA-Z0-9_-]*)\][+-]?[ \t]*(.*)$ 识别起始行。
// 折叠标记 +/- 仅识别并丢弃；未知类型由 resolve 降级为 note。
func (t *calloutTable) parseOpenLine(line []byte) (calloutOpen, bool) {
	raw := line
	if n := len(raw); n > 0 && raw[n-1] == '\n' {
		raw = raw[:n-1]
	}
	if n := len(raw); n > 0 && raw[n-1] == '\r' {
		raw = raw[:n-1]
	}
	if len(raw) == 0 || raw[0] != '>' {
		return calloutOpen{}, false
	}
	i := 1
	for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t') {
		i++
	}
	if i+1 >= len(raw) || raw[i] != '[' || raw[i+1] != '!' {
		return calloutOpen{}, false
	}
	i += 2
	start := i
	if i >= len(raw) || !isASCIIAlpha(raw[i]) {
		return calloutOpen{}, false
	}
	i++
	for i < len(raw) && (isASCIIAlphaNumeric(raw[i]) || raw[i] == '_' || raw[i] == '-') {
		i++
	}
	if i >= len(raw) || raw[i] != ']' {
		return calloutOpen{}, false
	}
	name := strings.ToLower(string(raw[start:i]))
	i++
	if i < len(raw) && (raw[i] == '+' || raw[i] == '-') {
		i++
	}
	for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t') {
		i++
	}
	title := strings.TrimSpace(string(raw[i:]))
	canonical, key, fallback := t.resolve(name)
	return calloutOpen{typ: canonical, title: title, titleKey: key, titleDefault: fallback}, true
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIAlphaNumeric(c byte) bool {
	return isASCIIAlpha(c) || (c >= '0' && c <= '9')
}

func isBlankLine(line []byte) bool {
	return len(bytes.TrimSpace(line)) == 0
}

// calloutNode 是块级 callout 容器；子节点为正文块（段落、嵌套 callout、表格、公式、代码块等）。
// titleRaw 保存自定义标题的 Markdown 原文；为空时在 AST 变换阶段解析 titleKey/titleDefault。
type calloutNode struct {
	ast.BaseBlock

	typ          string
	titleRaw     string
	titleKey     string
	titleDefault string
	pendingBlank bool
}

var kindCallout = ast.NewNodeKind("Callout")

func (n *calloutNode) Kind() ast.NodeKind { return kindCallout }

func (n *calloutNode) Dump(source []byte, level int) {
	ast.DumpHelper(n, source, level, map[string]string{
		"Type":         n.typ,
		"Title":        n.titleRaw,
		"TitleKey":     n.titleKey,
		"TitleDefault": n.titleDefault,
	}, nil)
}

// calloutTitleNode 承载已渲染的内联标题 HTML；默认标题为转义纯文本，自定义标题由同一 goldmark 管线内联解析。
type calloutTitleNode struct {
	ast.BaseInline
	html string
}

var kindCalloutTitle = ast.NewNodeKind("CalloutTitle")

func (n *calloutTitleNode) Kind() ast.NodeKind { return kindCalloutTitle }

func (n *calloutTitleNode) Dump(source []byte, level int) {
	ast.DumpHelper(n, source, level, map[string]string{"HTML": n.html}, nil)
}

// calloutContentNode 仅在正文非空时包一层 div.callout-content；只有标题的 callout 不产出空内容容器。
type calloutContentNode struct {
	ast.BaseBlock
}

var kindCalloutContent = ast.NewNodeKind("CalloutContent")

func (n *calloutContentNode) Kind() ast.NodeKind { return kindCalloutContent }

func (n *calloutContentNode) Dump(source []byte, level int) {
	ast.DumpHelper(n, source, level, nil, nil)
}

// calloutParser 以容器块方式解析 callout，使正文继续走 goldmark 的块/行内解析管线。
// 它复刻 PHP collectCalloutBody 的边界：允许中间空行（含未加 > 的空行），
// 但空行后紧跟同级另一个 [!type] 起始行时立即结束，让两个相邻 callout 保持分离。
type calloutParser struct {
	types *calloutTable
}

func (b *calloutParser) Trigger() []byte { return []byte{'>'} }

func (b *calloutParser) CanInterruptParagraph() bool { return true }

func (b *calloutParser) CanAcceptIndentedLine() bool { return false }

func (b *calloutParser) Open(parent ast.Node, reader text.Reader, pc parser.Context) (ast.Node, parser.State) {
	if pc.BlockOffset() != 0 {
		return nil, parser.NoChildren
	}
	line, _ := reader.PeekLine()
	if len(line) == 0 || line[0] != '>' {
		return nil, parser.NoChildren
	}
	opened, ok := b.types.parseOpenLine(line)
	if !ok {
		return nil, parser.NoChildren
	}
	// 起始行的标题已被提取，推进到行尾（保留换行）交给容器外层统一 AdvanceLine。
	n := len(line)
	if n > 0 && line[n-1] == '\n' {
		n--
	}
	if n > 0 && line[n-1] == '\r' {
		n--
	}
	if n > 0 {
		reader.Advance(n)
	}
	return &calloutNode{
		typ:          opened.typ,
		titleRaw:     opened.title,
		titleKey:     opened.titleKey,
		titleDefault: opened.titleDefault,
	}, parser.HasChildren
}

func (b *calloutParser) Continue(node ast.Node, reader text.Reader, pc parser.Context) parser.State {
	c, ok := node.(*calloutNode)
	if !ok {
		return parser.Close
	}
	line, _ := reader.PeekLine()
	if line == nil {
		return parser.Close
	}
	if isBlankLine(line) {
		// 尾部空行是否进入正文由后续行决定；此处仅标记，让正文段落正常闭合。
		c.pendingBlank = true
		return parser.Continue | parser.HasChildren
	}
	if line[0] != '>' {
		return parser.Close
	}
	if c.pendingBlank {
		if _, isNextCallout := b.types.parseOpenLine(line); isNextCallout {
			return parser.Close
		}
	}
	// 与 goldmark Blockquote 一致：剥掉 '>' 与其后最多一个空格/制表符；制表符按列宽补 padding。
	reader.Advance(1)
	if rest, _ := reader.PeekLine(); len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
		padding := 0
		if rest[0] == '\t' {
			padding = util.TabWidth(reader.LineOffset()) - 1
		}
		reader.AdvanceAndSetPadding(1, padding)
	}
	c.pendingBlank = false
	return parser.Continue | parser.HasChildren
}

func (b *calloutParser) Close(node ast.Node, reader text.Reader, pc parser.Context) {
	if c, ok := node.(*calloutNode); ok {
		c.pendingBlank = false
	}
}

// calloutTransformer 在行内解析完成后为每个 callout 补上标题节点与正文包裹节点。
// 放在 AST 变换阶段而不是块解析阶段，是为了让自定义标题与正文一样经过同一套 goldmark 行内解析。
type calloutTransformer struct {
	r *Renderer
}

func (t *calloutTransformer) Transform(doc *ast.Document, reader text.Reader, pc parser.Context) {
	var callouts []*calloutNode
	err := ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if entering {
			if c, ok := n.(*calloutNode); ok {
				callouts = append(callouts, c)
			}
		}
		return ast.WalkContinue, nil
	})
	if err != nil {
		// walker 自身不会返回错误；保留分支以满足错误必须显式处理的项目约束。
		return
	}
	for _, c := range callouts {
		t.wrap(c)
	}
}

func (t *calloutTransformer) wrap(c *calloutNode) {
	titleHTML := ""
	if c.titleRaw != "" {
		titleHTML = t.r.renderInline(c.titleRaw)
	} else {
		title := c.titleDefault
		if t.r.Title != nil {
			title = callLocalizedTitle(t.r.Title, c.titleKey, c.titleDefault)
		}
		titleHTML = string(util.EscapeHTML([]byte(title)))
	}
	title := &calloutTitleNode{html: titleHTML}
	if fc := c.FirstChild(); fc != nil {
		content := &calloutContentNode{}
		for child := fc; child != nil; {
			next := child.NextSibling()
			c.RemoveChild(c, child)
			content.AppendChild(content, child)
			child = next
		}
		c.AppendChild(c, content)
	}
	if fc := c.FirstChild(); fc != nil {
		c.InsertBefore(c, fc, title)
	} else {
		c.AppendChild(c, title)
	}
}

// callLocalizedTitle 隔离本地化回调的 panic：语言包/回调异常时退回内置缺省标题，保证渲染不中断。
func callLocalizedTitle(fn func(key, fallback string) string, key, fallback string) (title string) {
	defer func() {
		if recover() != nil {
			title = fallback
		}
	}()
	return fn(key, fallback)
}

func renderCallout(w util.BufWriter, source []byte, node ast.Node, entering bool) (ast.WalkStatus, error) {
	n, ok := node.(*calloutNode)
	if !ok {
		return ast.WalkContinue, nil
	}
	s := `</div>`
	if entering {
		s = `<div class="callout callout-` + n.typ + `">`
	}
	if _, err := w.WriteString(s); err != nil {
		return ast.WalkContinue, err
	}
	return ast.WalkContinue, nil
}

func renderCalloutTitle(w util.BufWriter, source []byte, node ast.Node, entering bool) (ast.WalkStatus, error) {
	n, ok := node.(*calloutTitleNode)
	if !ok {
		return ast.WalkContinue, nil
	}
	s := `</div>`
	if entering {
		s = `<div class="callout-title">` + n.html
	}
	if _, err := w.WriteString(s); err != nil {
		return ast.WalkContinue, err
	}
	return ast.WalkContinue, nil
}

func renderCalloutContent(w util.BufWriter, source []byte, node ast.Node, entering bool) (ast.WalkStatus, error) {
	s := `</div>`
	if entering {
		s = `<div class="callout-content">`
	}
	if _, err := w.WriteString(s); err != nil {
		return ast.WalkContinue, err
	}
	return ast.WalkContinue, nil
}

// 静态断言：自定义渲染函数签名必须符合 goldmark NodeRendererFunc 约定。
var _ renderer.NodeRendererFunc = renderCallout
