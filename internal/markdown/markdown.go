// Package markdown 实现内核默认的 Markdown 候选 HTML 渲染器。
// 它由 goldmark（GFM 表格 + 删除线）驱动，并复刻 PHP 版 Markdown 类的 Callout、块级/行内公式、
// 表格滚动容器与链接/图片 URL 策略。返回值只是候选 HTML，必须再交给 internal/render 的统一消毒出口；
// 本包不提供也不承诺“已消毒”输出，任何原始 HTML 都保持 goldmark 默认的 WithUnsafe(false) 行为（移除而非直出）。
package markdown

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/renderer"
	ghtml "github.com/yuin/goldmark/renderer/html"
	"github.com/yuin/goldmark/util"
)

// Renderer 是默认 Markdown 渲染器。零值可直接使用：默认标题取中文兜底，callout 取内置 13 类定义。
// 首次 Render 后配置即冻结，之后不应再修改 Title / CalloutFilter 字段（并发渲染时读取它们会产生数据竞争）。
type Renderer struct {
	// Title 可选：把 callout 默认标题本地化。key 为类型语言键（如 theme.callout.note），
	// fallback 为内置中文缺省标题；nil 时直接使用 fallback。自定义标题不经过该回调，而是按行内 Markdown 渲染。
	Title func(key, fallback string) string

	// CalloutFilter 可选：首次渲染前对内置 callout 定义的副本做增删改（对应 PHP markdown_callout_types 过滤器）。
	// 回调返回 nil 表示沿用传入的副本；非法规范类型名/别名会被丢弃，note 始终会被补回作为兜底类型。
	CalloutFilter func(defs map[string]CalloutDef) map[string]CalloutDef

	once   sync.Once
	engine goldmark.Markdown
	types  *calloutTable
}

// NewDefault 构造默认渲染器；title 可为 nil。等价于 &Renderer{Title: title}。
func NewDefault(title func(key, fallback string) string) *Renderer {
	return &Renderer{Title: title}
}

func (r *Renderer) init() {
	r.once.Do(func() {
		r.types = buildCalloutTable(r.CalloutFilter)
		r.engine = goldmark.New(
			// 只启用 PHP 版实际存在的 GFM 能力：表格（关闭对齐样式，PHP 不输出 align/style）与删除线。
			goldmark.WithExtensions(
				extension.NewTable(extension.WithTableCellAlignMethod(extension.TableCellAlignNone)),
				extension.Strikethrough,
			),
			goldmark.WithParserOptions(
				// 块级公式优先于普通块；callout 必须早于 goldmark 默认 Blockquote（800）判定。
				parser.WithBlockParsers(util.Prioritized(&mathBlockParser{}, 780)),
				parser.WithBlockParsers(util.Prioritized(&calloutParser{types: r.types}, 790)),
				parser.WithInlineParsers(util.Prioritized(&inlineMathParser{}, 450)),
				parser.WithASTTransformers(util.Prioritized(&calloutTransformer{r: r}, 500)),
			),
			goldmark.WithRendererOptions(
				// PHP parseInline 把段落内每个换行都输出为 <br>，等价于 goldmark 的硬换行模式。
				ghtml.WithHardWraps(),
				renderer.WithNodeRenderers(util.Prioritized(&nodeRenderer{r: r}, 100)),
			),
			// 不传 ghtml.WithUnsafe()：原始 HTML 维持 goldmark 默认的移除语义，绝不原样输出。
		)
	})
}

var nonceCounter uint64

// newNonce 为每次渲染生成不可从正文预测/伪造的占位前缀；crypto/rand 异常时退回进程内计数+时间哈希。
func newNonce() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err == nil {
		return hex.EncodeToString(raw[:])
	}
	counter := atomic.AddUint64(&nonceCounter, 1)
	sum := sha256.Sum256([]byte(fmt.Sprintf("myblog-markdown-%d-%d", counter, time.Now().UnixNano())))
	return hex.EncodeToString(sum[:16])
}

// Render 把 Markdown 原文转换为候选 HTML；输入为空返回空串，永不 panic，也不返回 error。
// 流程：统一换行 → 保护行内代码/公式中的竖线 → 消除 CommonMark 懒惰续行 → goldmark 解析与自定义渲染 → 还原竖线占位。
// 输出确定性：随机占位串只在内部使用并在返回前还原，同一输入的输出不随随机数变化。
// 注意：结果未经最终消毒（仍可能含 javascript: 链接被降级后的普通文字、外链 img 等），调用方必须走 render.Registry/Sanitizer。
func (r *Renderer) Render(source string) string {
	if r == nil {
		return ""
	}
	r.init()
	pipeToken := "CBMP" + newNonce() + "PIPE"
	src := normalizeNewlines(source)
	src = protectInlinePipes(src, pipeToken)
	src = normalizeLazyQuotes(src)
	var buf bytes.Buffer
	if err := r.engine.Convert([]byte(src), &buf); err != nil {
		// 写入 bytes.Buffer 不会失败；保留显式兜底，返回转义后的原文而不是恐慌或未过滤 HTML。
		return string(util.EscapeHTML([]byte(source)))
	}
	return strings.ReplaceAll(buf.String(), pipeToken, "|")
}

// renderInline 渲染单行内联 Markdown（callout 自定义标题）。
// 前置一个普通字符 "x" 再解析，避免以 #、-、>、$$ 等开头的标题被误识别成块级结构，随后剥掉该段落包装。
// 由于复用同一 goldmark 引擎，标题里的强调、代码、公式与链接策略与正文完全一致。
func (r *Renderer) renderInline(raw string) string {
	var buf bytes.Buffer
	if err := r.engine.Convert([]byte("x"+raw), &buf); err != nil {
		return string(util.EscapeHTML([]byte(raw)))
	}
	out := buf.String()
	const prefix = "<p>x"
	if !strings.HasPrefix(out, prefix) {
		return string(util.EscapeHTML([]byte(raw)))
	}
	out = strings.TrimPrefix(out, prefix)
	if strings.HasSuffix(out, "</p>\n") {
		return strings.TrimSuffix(out, "</p>\n")
	}
	return strings.TrimSuffix(out, "</p>")
}
