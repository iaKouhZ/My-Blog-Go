package markdown

import (
	"bufio"
	"bytes"

	blogrender "myblog/internal/render"

	gast "github.com/yuin/goldmark/ast"
	extast "github.com/yuin/goldmark/extension/ast"
	"github.com/yuin/goldmark/renderer"
	ghtml "github.com/yuin/goldmark/renderer/html"
	"github.com/yuin/goldmark/util"
)

// nodeRenderer 注册本包自定义节点与覆盖默认行为的渲染函数。
// 优先级 100 低于 goldmark 默认 HTML 渲染器（1000）与 GFM 表格（500），因此在初始化时后注册并覆盖同名 Kind：
// 链接/图片安全判定、表格滚动容器、公式、callout 全部由这里接管。
type nodeRenderer struct {
	r *Renderer
}

func (n *nodeRenderer) RegisterFuncs(reg renderer.NodeRendererFuncRegisterer) {
	reg.Register(kindInlineMath, renderInlineMath)
	reg.Register(kindMathBlock, renderMathBlock)
	reg.Register(kindCallout, renderCallout)
	reg.Register(kindCalloutTitle, renderCalloutTitle)
	reg.Register(kindCalloutContent, renderCalloutContent)

	reg.Register(gast.KindLink, renderLink)
	reg.Register(gast.KindImage, renderImage)
	reg.Register(gast.KindAutoLink, renderAutoLink)

	reg.Register(extast.KindTable, renderTable)
	reg.Register(extast.KindTableHeader, renderTableHeader)
	reg.Register(extast.KindTableRow, renderTableRow)
	reg.Register(extast.KindTableCell, renderTableCell)
}

// htmlBuffer 累积自定义渲染器产出的候选 HTML。写入片段时显式记录首个错误，
// 由 flush 统一返回给 goldmark，避免静默丢弃写入错误。
type htmlBuffer struct {
	buf bytes.Buffer
	bw  *bufio.Writer
	err error
}

func newHTMLBuffer() *htmlBuffer {
	h := &htmlBuffer{}
	h.bw = bufio.NewWriter(&h.buf)
	return h
}

// writeString 追加字符串片段；已有错误时保持首个错误不变。
func (h *htmlBuffer) writeString(s string) {
	if h.err != nil {
		return
	}
	_, h.err = h.bw.WriteString(s)
}

// write 追加字节片段；已有错误时保持首个错误不变。
func (h *htmlBuffer) write(p []byte) {
	if h.err != nil {
		return
	}
	_, h.err = h.bw.Write(p)
}

// flush 刷新缓冲并返回候选 HTML；刷新或任一写入错误都显式上报。
func (h *htmlBuffer) flush() ([]byte, error) {
	if err := h.bw.Flush(); err != nil {
		return nil, err
	}
	if h.err != nil {
		return nil, h.err
	}
	return h.buf.Bytes(), nil
}

// emitBuffer 把累积的候选 HTML 一次写入渲染器，并把写入错误交还 goldmark 处理。
func emitBuffer(w util.BufWriter, data []byte) error {
	_, err := w.Write(data)
	return err
}

// renderLink 复刻 PHP 的链接语义：仅相对地址或 http(s) 放行；不安全地址只保留链接文字，不产出 <a>。
// 安全链接与 PHP 一样附加 rel="noopener"；目标地址经 goldmark 的 URL 转义与属性转义输出。
func renderLink(w util.BufWriter, source []byte, node gast.Node, entering bool) (gast.WalkStatus, error) {
	n, ok := node.(*gast.Link)
	if !ok {
		return gast.WalkContinue, nil
	}
	if !blogrender.IsSafeURL(string(n.Destination)) {
		return gast.WalkContinue, nil
	}
	if !entering {
		if _, err := w.WriteString(`</a>`); err != nil {
			return gast.WalkContinue, err
		}
		return gast.WalkContinue, nil
	}
	h := newHTMLBuffer()
	h.writeString(`<a href="`)
	h.write(util.EscapeHTML(util.URLEscape(n.Destination, true)))
	h.writeString(`" rel="noopener"`)
	if n.Title != nil {
		h.writeString(` title="`)
		ghtml.DefaultWriter.Write(h.bw, n.Title)
		h.writeString(`"`)
	}
	h.writeString(`>`)
	data, err := h.flush()
	if err != nil {
		return gast.WalkContinue, err
	}
	if err := emitBuffer(w, data); err != nil {
		return gast.WalkContinue, err
	}
	return gast.WalkContinue, nil
}

// renderImage 复刻 PHP 的图片候选语义：不安全地址降级为转义后的 alt 纯文本；安全地址输出
// <img src alt title>，不附加事件属性或 style，最终外链策略仍由 render.Sanitizer 判定。
func renderImage(w util.BufWriter, source []byte, node gast.Node, entering bool) (gast.WalkStatus, error) {
	if !entering {
		return gast.WalkContinue, nil
	}
	n, ok := node.(*gast.Image)
	if !ok {
		return gast.WalkContinue, nil
	}
	// imageAltText 复用 goldmark Writer，产物已做 HTML 转义，可直接放进 alt 属性或作为降级文本输出。
	alt, err := imageAltText(n, source)
	if err != nil {
		return gast.WalkContinue, err
	}
	if !blogrender.IsSafeURL(string(n.Destination)) {
		if _, err := w.WriteString(alt); err != nil {
			return gast.WalkContinue, err
		}
		return gast.WalkSkipChildren, nil
	}
	h := newHTMLBuffer()
	h.writeString(`<img src="`)
	h.write(util.EscapeHTML(util.URLEscape(n.Destination, true)))
	h.writeString(`" alt="`)
	h.writeString(alt)
	h.writeString(`"`)
	if n.Title != nil {
		h.writeString(` title="`)
		ghtml.DefaultWriter.Write(h.bw, n.Title)
		h.writeString(`"`)
	}
	h.writeString(`>`)
	data, err := h.flush()
	if err != nil {
		return gast.WalkContinue, err
	}
	if err := emitBuffer(w, data); err != nil {
		return gast.WalkContinue, err
	}
	return gast.WalkSkipChildren, nil
}

// imageAltText 只收集图片 alt 的纯文本（含嵌套强调内的文字），与 goldmark 默认 alt 属性语义一致。
func imageAltText(n gast.Node, source []byte) (string, error) {
	h := newHTMLBuffer()
	var walk func(parent gast.Node) error
	walk = func(parent gast.Node) error {
		for c := parent.FirstChild(); c != nil; c = c.NextSibling() {
			switch t := c.(type) {
			case *gast.String:
				if t.IsCode() {
					h.write(t.Value)
				} else if t.IsRaw() {
					ghtml.DefaultWriter.RawWrite(h.bw, t.Value)
				} else {
					ghtml.DefaultWriter.Write(h.bw, t.Value)
				}
			case *gast.Text:
				ghtml.DefaultWriter.Write(h.bw, t.Value(source))
			default:
				if err := walk(c); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(n); err != nil {
		return "", err
	}
	data, err := h.flush()
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// renderAutoLink 对 CommonMark 自动链接同样执行安全 URL 判定；不安全（包括 mailto:）只输出转义后的标签文字。
func renderAutoLink(w util.BufWriter, source []byte, node gast.Node, entering bool) (gast.WalkStatus, error) {
	if !entering {
		return gast.WalkContinue, nil
	}
	n, ok := node.(*gast.AutoLink)
	if !ok {
		return gast.WalkContinue, nil
	}
	url := n.URL(source)
	label := n.Label(source)
	// PHP 的白名单不接受 mailto:，因此邮箱自动链接与普通不安全链接一样只保留文字。
	if n.AutoLinkType == gast.AutoLinkEmail || !blogrender.IsSafeURL(string(url)) {
		if _, err := w.Write(util.EscapeHTML(label)); err != nil {
			return gast.WalkContinue, err
		}
		return gast.WalkContinue, nil
	}
	h := newHTMLBuffer()
	h.writeString(`<a href="`)
	h.write(util.EscapeHTML(util.URLEscape(url, false)))
	h.writeString(`" rel="noopener">`)
	h.write(util.EscapeHTML(label))
	h.writeString(`</a>`)
	data, err := h.flush()
	if err != nil {
		return gast.WalkContinue, err
	}
	if err := emitBuffer(w, data); err != nil {
		return gast.WalkContinue, err
	}
	return gast.WalkContinue, nil
}

// renderTable 用外层滚动容器包裹表格：<div class="table-wrap"><table>…</table></div>（对应 PHP 宽表格横向滚动）。
func renderTable(w util.BufWriter, source []byte, node gast.Node, entering bool) (gast.WalkStatus, error) {
	s := `<div class="table-wrap"><table>`
	if !entering {
		s = `</table></div>`
	}
	if _, err := w.WriteString(s); err != nil {
		return gast.WalkContinue, err
	}
	return gast.WalkContinue, nil
}

// 表格结构渲染成 PHP 的顺序：thead/tr/th 为表头，tbody/tr/td 为数据行；列对齐信息在扩展配置中已关闭。
func renderTableHeader(w util.BufWriter, source []byte, node gast.Node, entering bool) (gast.WalkStatus, error) {
	s := `<thead><tr>`
	if !entering {
		s = `</tr></thead>`
		if node.NextSibling() != nil {
			s += `<tbody>`
		}
	}
	if _, err := w.WriteString(s); err != nil {
		return gast.WalkContinue, err
	}
	return gast.WalkContinue, nil
}

func renderTableRow(w util.BufWriter, source []byte, node gast.Node, entering bool) (gast.WalkStatus, error) {
	s := `</tr>`
	if entering {
		s = `<tr>`
	} else if node.NextSibling() == nil {
		s += `</tbody>`
	}
	if _, err := w.WriteString(s); err != nil {
		return gast.WalkContinue, err
	}
	return gast.WalkContinue, nil
}

func renderTableCell(w util.BufWriter, source []byte, node gast.Node, entering bool) (gast.WalkStatus, error) {
	cell, ok := node.(*extast.TableCell)
	if !ok {
		return gast.WalkContinue, nil
	}
	tag := "td"
	if cell.Parent() != nil && cell.Parent().Kind() == extast.KindTableHeader {
		tag = "th"
	}
	s := "<" + tag + ">"
	if !entering {
		s = "</" + tag + ">"
	}
	if _, err := w.WriteString(s); err != nil {
		return gast.WalkContinue, err
	}
	return gast.WalkContinue, nil
}
