package markdown

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

func mustEqual(t *testing.T, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("output mismatch\n got: %q\nwant: %q", got, want)
	}
}

func mustContain(t *testing.T, got string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Fatalf("output missing %q\n got: %q", want, got)
		}
	}
}

func mustNotContain(t *testing.T, got string, bad ...string) {
	t.Helper()
	for _, b := range bad {
		if strings.Contains(got, b) {
			t.Fatalf("output unexpectedly contains %q\n got: %q", b, got)
		}
	}
}

func TestGFMBlocksAndCodeFences(t *testing.T) {
	r := NewDefault(nil)
	src := "# Head\n\nPara line1\nline2\n\n---\n\n- a\n- b\n\n1. one\n2. two\n\n> quote\n\n**bold** *em* ~~del~~"
	got := r.Render(src)
	mustContain(t, got,
		"<h1>Head</h1>",
		"<p>Para line1<br>\nline2</p>",
		"<hr>",
		"<ul>", "<li>a</li>", "<li>b</li>",
		"<ol>", "<li>one</li>", "<li>two</li>",
		"<blockquote>\n<p>quote</p>\n</blockquote>",
		"<strong>bold</strong> <em>em</em> <del>del</del>",
	)

	fenced := "```go\nfmt.Println(\"hi\") <tag> & $x$ | y\n```"
	got = r.Render(fenced)
	mustContain(t, got,
		`<pre><code class="language-go">fmt.Println(&quot;hi&quot;) &lt;tag&gt; &amp; $x$ | y`+"\n</code></pre>")
	mustNotContain(t, got, `tex-inline`, "<tag>")

	got = r.Render("```\nplain | code\n```")
	mustContain(t, got, "<pre><code>plain | code\n</code></pre>")
	mustNotContain(t, got, `class="language-`)
}

func TestInlineMath(t *testing.T) {
	r := NewDefault(nil)

	got := r.Render("$x^2 + y$")
	mustContain(t, got, `<span class="tex-inline">x^2 + y</span>`)
	if n := strings.Count(got, `class="tex-inline"`); n != 1 {
		t.Fatalf("expected one inline math span, got %d in %q", n, got)
	}

	// \$ 是公式内容的一部分，不能提前结束公式。
	got = r.Render(`$a \$ b$`)
	mustContain(t, got, `<span class="tex-inline">a \$ b</span>`)
	if n := strings.Count(got, `class="tex-inline"`); n != 1 {
		t.Fatalf("escaped dollar should stay inside one formula, got %q", got)
	}

	// TeX 中的 HTML 元字符必须转义，不能形成标签或事件属性。
	got = r.Render(`$\frac{a}{<b>} & "q"$`)
	mustContain(t, got, `<span class="tex-inline">\frac{a}{&lt;b&gt;} &amp; &quot;q&quot;</span>`)
	mustNotContain(t, got, "<b>", `onerror=`)

	for _, src := range []string{
		"$a$$b$", // 相邻/重叠的 $$ 不构成行内公式
		"$a\nb$", // PHP 行内公式不跨行
		`\$not$`, // 反斜杠转义的开头 $ 不是公式
		"$$",     // 空 $$ 不是行内公式
	} {
		got = r.Render(src)
		mustNotContain(t, got, `class="tex-inline"`)
	}

	// 行内代码先于公式保护：代码里的 $ 不参与公式解析。
	got = r.Render("`$not$` and $yes$")
	mustContain(t, got, `<code>$not$</code>`, `<span class="tex-inline">yes</span>`)
	if n := strings.Count(got, `class="tex-inline"`); n != 1 {
		t.Fatalf("code span dollars must not become math, got %q", got)
	}

	// 内容含反引号但由公式先开始时，goldmark 公式解析器整体消费，不再把反引号当代码跨度。
	got = r.Render("$a `b|c` d$")
	mustContain(t, got, `<span class="tex-inline">a `+"`b|c`"+` d</span>`)
}

func TestBlockMath(t *testing.T) {
	r := NewDefault(nil)

	src := "$$\na < b & c \\\\ d\n$$"
	got := r.Render(src)
	mustContain(t, got, "<div class=\"tex-block\">\na &lt; b &amp; c \\\\ d\n</div>")
	mustNotContain(t, got, "<span", "<b>")

	// 同行闭合后的尾文重新进入段落解析；紧邻正文时公式也自成一个块。
	mustEqual(t, r.Render("$$x$$ trailing"), "<div class=\"tex-block\">x</div><p>trailing</p>\n")
	got = r.Render("before\n$$x$$\nafter")
	mustContain(t, got, "<p>before</p>", `<div class="tex-block">x</div>`, "<p>after</p>")
	mustNotContain(t, got, "<p>before<br>")

	// 多行闭合行的尾文同样保留。
	got = r.Render("$$a\nb$$ tail")
	mustContain(t, got, "<div class=\"tex-block\">a\nb</div>", "<p>tail</p>")

	// 未闭合的 $$ 偏安全地降级为普通段落，不吞掉后文。
	mustEqual(t, r.Render("$$unclosed\nstill text"), "<p>$$unclosed<br>\nstill text</p>\n")
	mustEqual(t, r.Render("$$unclosed\n\nnext"), "<p>$$unclosed</p>\n<p>next</p>\n")

	// PHP 允许任意缩进后的 $$ 作为块级公式。
	got = r.Render("  $$x$$")
	mustContain(t, got, `<div class="tex-block">x</div>`)

	// callout 内未闭合的 $$ 同样只降级为普通段落，不破坏 callout 结构。
	got = r.Render("> [!note]\n> $$unclosed\n> more")
	mustContain(t, got, `<div class="callout callout-note"><div class="callout-title">笔记</div><div class="callout-content"><p>$$unclosed<br>`+"\n"+`more</p>`)
	mustNotContain(t, got, "tex-block")
}

func TestTablesAndPipeProtection(t *testing.T) {
	r := NewDefault(nil)

	got := r.Render("| a | b |\n|---|---|\n| 1 | 2 |")
	mustEqual(t, got, `<div class="table-wrap"><table><thead><tr><th>a</th><th>b</th></tr></thead><tbody><tr><td>1</td><td>2</td></tr></tbody></table></div>`)

	// 对齐分隔行被接受，但 PHP 不输出 align/style；这里也必须不输出。
	got = r.Render("| l | c | r |\n|:---|:---:|---:|\n| 1 | 2 | 3 |")
	mustContain(t, got, "<th>l</th><th>c</th><th>r</th>")
	mustNotContain(t, got, "align=", "style=", "text-align")

	// 公式与行内代码中的竖线不能拆列，包括未转义的 |x| 与 \left|x\right|。
	src := "| expr | note |\n|---|---|\n| $\\left|x\\right|$ | `a|b` |\n| $|x|$ | y |"
	got = r.Render(src)
	if n := strings.Count(got, "<th>"); n != 2 {
		t.Fatalf("expected 2 header cells, got %d: %q", n, got)
	}
	if n := strings.Count(got, "<td>"); n != 4 {
		t.Fatalf("expected 4 body cells, got %d: %q", n, got)
	}
	mustContain(t, got, `<div class="table-wrap">`, `<th>expr</th><th>note</th>`,
		`<td><span class="tex-inline">\left|x\right|</span></td>`,
		`<td><code>a|b</code></td>`,
		`<td><span class="tex-inline">|x|</span></td><td>y</td>`)

	// 普通单元格里的 \| 解开为字面 | 且不拆列；公式与代码中的 \| 原样保留在各自内容里（PHP 先保护后切分）。
	src = "| a \\| b | c |\n|---|---|\n| $a \\| b$ | `c\\|d` |"
	got = r.Render(src)
	mustContain(t, got, "<th>a | b</th><th>c</th>",
		`<td><span class="tex-inline">a \| b</span></td>`, `<td><code>c\|d</code></td>`)
	if n := strings.Count(got, "<th>"); n != 2 {
		t.Fatalf("escaped pipes must not split header cells: %q", got)
	}
}

func TestCalloutCanonicalTypesAndAliases(t *testing.T) {
	r := NewDefault(nil)
	types := []struct {
		name  string
		title string
	}{
		{"note", "笔记"}, {"abstract", "摘要"}, {"info", "信息"}, {"todo", "待办"},
		{"tip", "提示"}, {"success", "成功"}, {"question", "问题"}, {"warning", "注意"},
		{"failure", "失败"}, {"danger", "危险"}, {"bug", "缺陷"}, {"example", "示例"}, {"quote", "引述"},
	}
	for _, tt := range types {
		t.Run(tt.name, func(t *testing.T) {
			got := r.Render("> [!" + tt.name + "]")
			want := `<div class="callout callout-` + tt.name + `"><div class="callout-title">` + tt.title + `</div></div>`
			mustEqual(t, got, want)
		})
	}

	aliases := map[string]string{
		"summary": "abstract", "tldr": "abstract",
		"hint": "tip", "important": "tip",
		"check": "success", "done": "success",
		"help": "question", "faq": "question",
		"caution": "warning", "attention": "warning",
		"fail": "failure", "missing": "failure",
		"error": "danger",
		"cite":  "quote",
	}
	for alias, canonical := range aliases {
		t.Run("alias_"+alias, func(t *testing.T) {
			got := r.Render("> [!" + alias + "]")
			mustContain(t, got, `<div class="callout callout-`+canonical+`">`)
			mustNotContain(t, got, "callout-"+alias+`">`)
		})
	}

	// 类型名大小写不敏感；未知类型落到 note；可选折叠标记 +/- 被丢弃。
	mustContain(t, r.Render("> [!TIP]"), `<div class="callout callout-tip"><div class="callout-title">提示</div></div>`)
	mustEqual(t, r.Render("> [!no-such-type]"), `<div class="callout callout-note"><div class="callout-title">笔记</div></div>`)
	mustEqual(t, r.Render("> [!tip]+"), `<div class="callout callout-tip"><div class="callout-title">提示</div></div>`)
	mustEqual(t, r.Render("> [!tip]-"), `<div class="callout callout-tip"><div class="callout-title">提示</div></div>`)
	mustEqual(t, r.Render("> [!tip]- Custom"), `<div class="callout callout-tip"><div class="callout-title">Custom</div></div>`)
	mustEqual(t, r.Render(">[!note]"), `<div class="callout callout-note"><div class="callout-title">笔记</div></div>`)

	// 不满足 [!type] 语法的行仍是普通引用，而不是 callout。
	for _, src := range []string{"> [!note", "> [!] x", "> [!1abc] x", "> [!bad name] x"} {
		got := r.Render(src)
		mustNotContain(t, got, "callout callout-")
	}
}

func TestCalloutTitles(t *testing.T) {
	r := NewDefault(nil)

	// 自定义标题走行内 Markdown；只有标题时不产出 callout-content。
	got := r.Render("> [!tip] **Bold** *em* `code` ~~del~~ [l](https://e.com) $x$")
	want := `<div class="callout callout-tip"><div class="callout-title"><strong>Bold</strong> <em>em</em> <code>code</code> <del>del</del> <a href="https://e.com" rel="noopener">l</a> <span class="tex-inline">x</span></div></div>`
	mustEqual(t, got, want)
	mustNotContain(t, got, "<p>", "callout-content")

	// 默认标题经注入的本地化回调取得，作为纯文本转义输出；自定义标题不触发回调。
	var mu sync.Mutex
	type call struct{ key, fallback string }
	var calls []call
	r = NewDefault(func(key, fallback string) string {
		mu.Lock()
		calls = append(calls, call{key, fallback})
		mu.Unlock()
		return "<Loc:" + fallback + ">"
	})
	got = r.Render("> [!tip]\n> body")
	mustContain(t, got, `<div class="callout-title">&lt;Loc:提示&gt;</div>`)
	mustNotContain(t, got, "<Loc:")
	mu.Lock()
	if len(calls) != 1 || calls[0].key != "theme.callout.tip" || calls[0].fallback != "提示" {
		t.Fatalf("unexpected Title callbacks: %#v", calls)
	}
	mu.Unlock()

	got = r.Render("> [!tip] Mine")
	mustContain(t, got, `<div class="callout-title">Mine</div>`)
	mu.Lock()
	if len(calls) != 1 {
		t.Fatalf("custom title must not call TitleFunc, calls: %#v", calls)
	}
	mu.Unlock()

	// 本地化回调 panic 时退回内置缺省标题，不影响整页渲染。
	r = NewDefault(func(key, fallback string) string { panic("locale backend down") })
	mustEqual(t, r.Render("> [!tip]\n> body"), "<div class=\"callout callout-tip\"><div class=\"callout-title\">提示</div><div class=\"callout-content\"><p>body</p>\n</div></div>")

	// 标题里的不安全链接与原始 HTML 和正文一样被中性化。
	got = r.Render("> [!tip] [bad](javascript:alert(1)) <script>alert(2)</script>")
	mustContain(t, got, `<div class="callout-title">bad `)
	mustNotContain(t, got, "<script", `javascript:`, "<a ")
}

func TestCalloutFilterCustomization(t *testing.T) {
	r := &Renderer{
		Title: func(key, fallback string) string {
			if key == "custom.key" {
				return "本地化-" + fallback
			}
			return fallback
		},
		CalloutFilter: func(defs map[string]CalloutDef) map[string]CalloutDef {
			defs["note"] = CalloutDef{TitleKey: "theme.callout.note", TitleDefault: "改过的笔记"}
			defs["custom"] = CalloutDef{
				Aliases:      []string{"myalias", "UPPER", "bad_alias", "9bad"},
				TitleKey:     "custom.key",
				TitleDefault: "自定义",
			}
			defs["Bad_Name"] = CalloutDef{TitleDefault: "should drop"}
			defs["xss\"] onmouseover=\"x"] = CalloutDef{TitleDefault: "drop"}
			defs["bad"] = CalloutDef{Aliases: []string{"good-alias"}, TitleDefault: "Bad"}
			delete(defs, "bug")
			return defs
		},
	}

	mustContain(t, r.Render("> [!custom]"), `<div class="callout callout-custom"><div class="callout-title">本地化-自定义</div></div>`)
	mustContain(t, r.Render("> [!myalias]"), `<div class="callout callout-custom">`)
	mustContain(t, r.Render("> [!upper]"), `<div class="callout callout-custom"><div class="callout-title">本地化-自定义</div></div>`)
	mustContain(t, r.Render("> [!good-alias]"), `<div class="callout callout-bad">`)
	got := r.Render("> [!note]")
	mustEqual(t, got, `<div class="callout callout-note"><div class="callout-title">改过的笔记</div></div>`)

	// 非法别名（下划线、数字开头）被丢弃后落回 note；被删除的 bug 也落回 note。
	for _, src := range []string{"> [!bad_alias]", "> [!bug]", "> [!badname]", `> [!Bad_Name]`} {
		got = r.Render(src)
		mustContain(t, got, `<div class="callout callout-note"><div class="callout-title">改过的笔记</div></div>`)
		mustNotContain(t, got, "onmouseover", "Bad_Name")
	}
	// 直接以数字开头的 [!9bad] 连 callout 起始语法都不满足，保持普通引用。
	mustNotContain(t, r.Render("> [!9bad]"), "callout callout-")

	// 过滤器返回 nil 时沿用默认定义副本。
	r = &Renderer{CalloutFilter: func(map[string]CalloutDef) map[string]CalloutDef { return nil }}
	mustEqual(t, r.Render("> [!tip]"), `<div class="callout callout-tip"><div class="callout-title">提示</div></div>`)
	// 过滤器 panic 时退回全新内置定义，渲染器仍可正常使用。
	r = &Renderer{CalloutFilter: func(map[string]CalloutDef) map[string]CalloutDef { panic("bad plugin filter") }}
	mustEqual(t, r.Render("> [!tip]"), `<div class="callout callout-tip"><div class="callout-title">提示</div></div>`)
	// 过滤器删除 note 时仍自动补回内置 note 兜底。
	r = &Renderer{CalloutFilter: func(defs map[string]CalloutDef) map[string]CalloutDef {
		delete(defs, "note")
		return defs
	}}
	mustEqual(t, r.Render("> [!tip]"), `<div class="callout callout-tip"><div class="callout-title">提示</div></div>`)
	mustEqual(t, r.Render("> [!missing-type]"), `<div class="callout callout-note"><div class="callout-title">笔记</div></div>`)
}

func TestCalloutNestingAndBoundaries(t *testing.T) {
	r := NewDefault(nil)

	// 嵌套 callout：内层结束后的外层正文仍留在外层 callout 内。
	src := "> [!note]\n> > [!tip] Inner\n> > inner body\n> outer body"
	want := "<div class=\"callout callout-note\"><div class=\"callout-title\">笔记</div><div class=\"callout-content\"><div class=\"callout callout-tip\"><div class=\"callout-title\">Inner</div><div class=\"callout-content\"><p>inner body</p>\n</div></div><p>outer body</p>\n</div></div>"
	mustEqual(t, r.Render(src), want)

	// 只有标题的外层 callout 仍可包含嵌套的纯引用。
	got := r.Render("> [!note] Outer\n> > plain nested\n> back outer")
	mustContain(t, got, `<div class="callout-title">Outer</div>`, `<div class="callout-content"><blockquote>`,
		"<p>plain nested</p>\n</blockquote>\n<p>back outer</p>")

	// 普通引用里的 callout。
	got = r.Render("> > [!tip] Inner")
	mustContain(t, got, "<blockquote>\n<div class=\"callout callout-tip\">")

	// 三层嵌套 callout：每层正文只属于对应层，不互相泄漏。
	got = r.Render("> [!note] L1\n> > [!tip] L2\n> > > [!warning] L3\n> > > deep\n> > l2 after\n> l1 after")
	if n := strings.Count(got, `<div class="callout callout-`); n != 3 {
		t.Fatalf("expected 3 nested callouts, got %d: %q", n, got)
	}
	mustContain(t, got,
		`<div class="callout callout-note"><div class="callout-title">L1</div><div class="callout-content"><div class="callout callout-tip"><div class="callout-title">L2</div><div class="callout-content"><div class="callout callout-warning"><div class="callout-title">L3</div><div class="callout-content"><p>deep</p>`,
		"</div></div><p>l2 after</p>\n</div></div><p>l1 after</p>\n</div></div>",
	)

	// 外层 callout 内空行后的两个嵌套 callout 是兄弟关系（空行断开内层）；用带 > 的空白行与裸空行结果一致。
	quotedBlank := r.Render("> [!note] Outer\n> > [!tip] First\n> > body1\n>\n> > [!warning] Second\n> > body2\n> outer")
	rawBlank := r.Render("> [!note] Outer\n> > [!tip] First\n> > body1\n\n> > [!warning] Second\n> > body2\n> outer")
	mustEqual(t, rawBlank, quotedBlank)
	if n := strings.Count(quotedBlank, `<div class="callout callout-`); n != 3 {
		t.Fatalf("expected one outer plus two sibling inner callouts, got %d: %q", n, quotedBlank)
	}
	mustContain(t, quotedBlank,
		"<p>body1</p>\n</div></div><div class=\"callout callout-warning\"><div class=\"callout-title\">Second</div><div class=\"callout-content\"><p>body2</p>\n</div></div><p>outer</p>\n</div></div>",
	)

	// 引用的边界不让懒续行把外部正文吞进 callout/引用。
	mustEqual(t, r.Render("> [!note]\noutside"), "<div class=\"callout callout-note\"><div class=\"callout-title\">笔记</div></div><p>outside</p>\n")
	mustContain(t, r.Render("> [!note]\n# heading"), `<div class="callout callout-note"><div class="callout-title">笔记</div></div><h1>heading</h1>`)

	// callout 中的空行（无论是否带 > 前缀）不终结块；相邻 callout 仅在空行后断开。
	got = r.Render("> [!note] Title\n> first\n>\n> second\n\n> [!tip]\n> third")
	mustContain(t, got, `<p>first</p>`+"\n<p>second</p>", `<div class="callout callout-tip"><div class="callout-title">提示</div><div class="callout-content"><p>third</p>`)
	if n := strings.Count(got, `<div class="callout callout-`); n != 2 {
		t.Fatalf("expected two sibling callouts, got %d: %q", n, got)
	}
	// 根 callout 后紧跟（无空行）第二个 [!type] 是前一个 callout 的字面正文，而不是新 callout。
	got = r.Render("> [!note] a\n> [!tip] b")
	mustContain(t, got, `<p>[!tip] b</p>`)
	if n := strings.Count(got, `<div class="callout callout-`); n != 1 {
		t.Fatalf("unquoted adjacent marker must stay literal text, got %q", got)
	}
	// 空行后同级另一个 callout 才会断开并形成第二个 callout。
	got = r.Render("> [!note] one\n\n> [!warning] two")
	mustEqual(t, got, `<div class="callout callout-note"><div class="callout-title">one</div></div><div class="callout callout-warning"><div class="callout-title">two</div></div>`)

	// 普通引用没有 callout 的跨空行延续；且外部行不产生懒惰续行。
	got = r.Render("> plain\n\n> plain2")
	if n := strings.Count(got, "<blockquote>"); n != 2 {
		t.Fatalf("expected two separate blockquotes, got %q", got)
	}
	mustEqual(t, r.Render("> plain\noutside"), "<blockquote>\n<p>plain</p>\n</blockquote>\n<p>outside</p>\n")
	mustEqual(t, r.Render("> plain\n> > nested\n> back"), "<blockquote>\n<p>plain</p>\n<blockquote>\n<p>nested</p>\n</blockquote>\n<p>back</p>\n</blockquote>\n")
}

func TestCalloutContainsCodeTableMath(t *testing.T) {
	r := NewDefault(nil)
	src := "> [!tip] Rich\n> ```go\n> fmt.Println(\"|\")\n> ```\n\n> | a | b |\n> |---|---|\n> | $|x|$ | `c|d` |\n\n> $$a|b$$\n\n> after *em*"
	got := r.Render(src)
	mustContain(t, got,
		`<div class="callout callout-tip"><div class="callout-title">Rich</div><div class="callout-content">`,
		`<pre><code class="language-go">fmt.Println(&quot;|&quot;)`+"\n</code></pre>",
		`<div class="table-wrap"><table><thead><tr><th>a</th><th>b</th></tr></thead><tbody><tr><td><span class="tex-inline">|x|</span></td><td><code>c|d</code></td></tr></tbody></table></div>`,
		`<div class="tex-block">a|b</div>`,
		`<p>after <em>em</em></p>`,
	)
	if n := strings.Count(got, `<div class="callout callout-`); n != 1 {
		t.Fatalf("expected single callout wrapping rich content, got %q", got)
	}
	mustNotContain(t, got, "<blockquote")
}

func TestRawHTMLNeverPassesThroughCandidate(t *testing.T) {
	r := NewDefault(nil)

	got := r.Render("<script>alert(1)</script>\n\n<b onclick=\"x\">hi</b>")
	mustNotContain(t, got, "<script", "</script>", "<b ", "onclick")

	got = r.Render("**safe** <span onmouseover=\"x\">no</span> <img src=x onerror=alert(1)>")
	mustContain(t, got, "<strong>safe</strong>", "no")
	mustNotContain(t, got, "<span", "<img", "onmouseover", "onerror")

	// 代码里的 HTML 是代码文本，必须转义而不是被移除或执行。
	got = r.Render("```html\n<script>alert(1)</script>\n```")
	mustContain(t, got, "&lt;script&gt;alert(1)&lt;/script&gt;")
	mustNotContain(t, got, "<script")
	got = r.Render("`<b onclick=x>`")
	mustContain(t, got, "<code>&lt;b onclick=x&gt;</code>")

	// HTML 块整段移除。
	got = r.Render("<iframe src=\"https://evil.example\"></iframe>")
	mustNotContain(t, got, "<iframe", "evil.example")
}

func TestLinkAndImageURLPolicyInMarkdown(t *testing.T) {
	r := NewDefault(nil)

	unsafe := []string{
		"javascript:alert(1)",
		"JaVaScRiPt:alert(1)",
		"java%09script:alert(1)",
		"%6a%61%76%61%73%63%72%69%70%74:alert(1)",
		"%256a%2561%2576%2561%2573%2563%2572%2569%2570%2574:alert(1)",
		"&#106;avascript:alert(1)",
		"vbscript:msgbox(1)",
		"data:text/html;base64,PHNjcmlwdD4=",
		"mailto:someone@example.com",
		"file:///etc/passwd",
		"ftp://example.com/a",
	}
	for _, dest := range unsafe {
		t.Run("unsafe_"+dest, func(t *testing.T) {
			got := r.Render("[label](" + dest + ")")
			mustNotContain(t, got, "<a", "href=")
			mustContain(t, got, "label")

			got = r.Render("![pic](" + dest + ")")
			mustNotContain(t, got, "<img", "src=")
			mustContain(t, got, "pic")
		})
	}

	// 相对地址与 http(s) 链接放行，并像 PHP 一样附加 rel="noopener"。
	got := r.Render("[ok](https://example.com/a?b=1&c=2) [rel](/a/b) [frag](#x) [proto](//cdn.example/a)")
	mustContain(t,
		got,
		`<a href="https://example.com/a?b=1&amp;c=2" rel="noopener">ok</a>`,
		`<a href="/a/b" rel="noopener">rel</a>`,
		`<a href="#x" rel="noopener">frag</a>`,
		`<a href="//cdn.example/a" rel="noopener">proto</a>`,
	)

	// 图片候选保留外链与协议相对地址，交由内核统一消毒出口决定是否放行/降级。
	got = r.Render("![local](/img/a.png) ![ext](https://cdn.example/a.png) ![proto](//cdn.example/b.png)")
	mustContain(t, got,
		`<img src="/img/a.png" alt="local">`,
		`<img src="https://cdn.example/a.png" alt="ext">`,
		`<img src="//cdn.example/b.png" alt="proto">`,
	)

	// alt 文本转义；不安全图片降级为纯文本 alt。
	got = r.Render(`![a & "q" \*star\*](javascript:alert(1))`)
	mustNotContain(t, got, "<img", "javascript:")
	mustContain(t, got, `a &amp; &quot;q&quot; *star*`)

	// 自动链接同样只接受 http(s)；mailto 自动链接降级为文字。
	got = r.Render("<https://example.com> <user@example.com>")
	mustContain(t, got, `<a href="https://example.com" rel="noopener">https://example.com</a>`, "user@example.com")
	mustNotContain(t, got, "mailto:")
}

func TestNewlinesDeterminismAndConcurrentUse(t *testing.T) {
	r := NewDefault(func(key, fallback string) string { return fallback })
	inputs := []string{
		"# H\n\n> [!tip] **T**\n> - a\n> - b\n>\n> | a | b |\n> |---|---|\n> | $|x|$ | `c|d` |\n>\n> $$a|b$$\n>\n> end",
		"| h | k |\n|---|---|\n| $a \\$ b$ | x |\n\n- item\n- item2\n\n```go\nfmt.Println(1)\n```",
		"> [!unknown]- Custom `code`\n> > [!tip] Inner\n> > body\n> outside *em*",
		"[ok](https://example.com) ![bad](javascript:alert(1)) <script>x</script>",
	}
	want := make([]string, len(inputs))
	// CRLF 输入应与 LF 输出一致。
	for i, src := range inputs {
		lf := r.Render(src)
		crlf := r.Render(strings.ReplaceAll(src, "\n", "\r\n"))
		mustEqual(t, crlf, lf)
		if strings.Contains(lf, "CBMP") {
			t.Fatalf("internal placeholder leaked in output for case %d: %q", i, lf)
		}
		for j := 0; j < 10; j++ {
			if got := r.Render(src); got != lf {
				t.Fatalf("render not deterministic for case %d\nfirst: %q\nagain: %q", i, lf, got)
			}
		}
		want[i] = lf
	}

	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				idx := (g + i) % len(want)
				got := r.Render(inputs[idx])
				if got != want[idx] {
					errs <- fmt.Sprintf("concurrent render mismatch for input %d", idx)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
}

func TestZeroValueAndNilRenderer(t *testing.T) {
	var r Renderer
	mustEqual(t, r.Render("> [!tip]\n> body"),
		"<div class=\"callout callout-tip\"><div class=\"callout-title\">提示</div><div class=\"callout-content\"><p>body</p>\n</div></div>")

	var nilRenderer *Renderer
	mustEqual(t, nilRenderer.Render("anything"), "")
	mustEqual(t, r.Render(""), "")
}
