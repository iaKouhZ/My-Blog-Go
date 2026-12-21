package render

import (
	"html"
	"strings"
	"testing"
)

func assertEqual(t *testing.T, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("output mismatch\n got: %q\nwant: %q", got, want)
	}
}

func assertContains(t *testing.T, got string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Fatalf("output missing %q\n got: %q", want, got)
		}
	}
}

func assertNotContains(t *testing.T, got string, bads ...string) {
	t.Helper()
	for _, bad := range bads {
		if strings.Contains(got, bad) {
			t.Fatalf("output unexpectedly contains %q\n got: %q", bad, got)
		}
	}
}

func TestSanitizerStrictWhitelistAndAttributes(t *testing.T) {
	s := NewSanitizer()

	// 不在各元素白名单内的属性一律剥离，包括 class（只允许 code/pre/span/div）、style、事件属性、id、data-*。
	in := `<p onclick="x" style="color:red" class="lead" id="p1" data-x="1">hello <strong>bold</strong> <b>b</b> <em>em</em> <i>i</i> <del>d</del> <s>s</s> <sup>1</sup> <sub>2</sub><br><hr></p>`
	want := `<p>hello <strong>bold</strong> <b>b</b> <em>em</em> <i>i</i> <del>d</del> <s>s</s> <sup>1</sup> <sub>2</sub><br><hr></p>`
	assertEqual(t, s.Sanitize(in), want)

	// 全部白名单标签都被保留。
	in = `<h1>h1</h1><h2>h2</h2><h3>h3</h3><h4>h4</h4><h5>h5</h5><h6>h6</h6>` +
		`<blockquote>q</blockquote><pre>pre</pre><code>code</code>` +
		`<ul><li>u</li></ul><ol><li>o</li></ol>` +
		`<table><thead><tr><th>h</th></tr></thead><tbody><tr><td>d</td></tr></tbody></table>` +
		`<figure><figcaption>cap</figcaption></figure>`
	assertEqual(t, s.Sanitize(in), in)

	// 允许的属性与 class 仅落在指定元素上。
	in = `<a href="https://example.com" title="T" rel="noopener" target="_blank" class="c" download>link</a>` +
		`<img src="/a.png" alt="A" title="T" width="10" height="10" loading="lazy" referrerpolicy="no-referrer" onerror="x" class="c">` +
		`<code class="language-go" onclick="x">c</code><pre class="hl" id="x">p</pre>` +
		`<span class="tex-inline" style="x">s</span><div class="callout callout-note" data-y="1"><div class="callout-title">t</div></div>`
	want = `<a href="https://example.com" title="T" rel="noopener">link</a>` +
		`<img src="/a.png" alt="A" title="T">` +
		`<code class="language-go">c</code><pre class="hl">p</pre>` +
		`<span class="tex-inline">s</span><div class="callout callout-note"><div class="callout-title">t</div></div>`
	assertEqual(t, s.Sanitize(in), want)

	// 元素名大小写混合同样按白名单处理。
	assertEqual(t, s.Sanitize(`<P OnClick="x">Hi</P><STRONG>ok</STRONG>`), `<p>Hi</p><strong>ok</strong>`)
}

func TestSanitizerDangerousTagsRemovedEntirely(t *testing.T) {
	s := NewSanitizer()
	payloads := []struct {
		name string
		html string
	}{
		{"script", `<script>MARKER</script>`},
		{"style", `<style>MARKER</style>`},
		{"iframe", `<iframe src="https://evil.example">MARKER</iframe>`},
		{"object", `<object data="MARKER">MARKER</object>`},
		{"form", `<form action="javascript:x"><input value="MARKER"><button>MARKER</button></form>`},
		{"button", `<button formaction="javascript:x">MARKER</button>`},
		{"textarea", `<textarea>MARKER</textarea>`},
		{"select", `<select><option>MARKER</option></select>`},
		{"video", `<video src="MARKER">MARKER</video>`},
		{"audio", `<audio src="MARKER">MARKER</audio>`},
		{"embed", `<embed src="MARKER">`},
		{"input", `<input value="MARKER" onfocus="x">`},
		{"link", `<link rel="stylesheet" href="MARKER">`},
		{"meta", `<meta http-equiv="refresh" content="0;url=MARKER">`},
		{"base", `<base href="MARKER">`},
	}
	for _, tc := range payloads {
		t.Run(tc.name, func(t *testing.T) {
			in := `<p>before</p>` + tc.html + `<p>after</p>`
			out := s.Sanitize(in)
			assertEqual(t, out, `<p>before</p><p>after</p>`)
			assertNotContains(t, out, "MARKER", "<"+tc.name)
		})
	}

	// 危险标签嵌套在未知标签/白名单标签内时也连同内容删除；未知标签本身只解包保留子节点。
	in := `<section><script>bad</script><p>ok</p></section><div><iframe src=x></iframe>keep</div>`
	out := s.Sanitize(in)
	assertEqual(t, out, `<p>ok</p><div>keep</div>`)
	assertNotContains(t, out, "<section", "<script", "<iframe", "bad")

	// 未知标签解包、注释与处理指令删除。
	in = `keep <unknown-tag data-x="1"><b>me</b></unknown-tag><!-- comment --><?php echo 1; ?> <em>now</em>`
	assertEqual(t, s.Sanitize(in), `keep <b>me</b> <em>now</em>`)

	// title/noscript/frameset 不在 PHP 危险标签表内：只解包保留文本或已清洗子节点（bluemonday 默认会吞内容）。
	in = `<title>T</title><noscript>fallback</noscript><frameset><p>frame child</p></frameset>`
	assertEqual(t, s.Sanitize(in), `Tfallback<p>frame child</p>`)

	// 危险段落在未闭合时也不会把后续正文输出为可执行标记。
	out = s.Sanitize(`<p>ok</p><script>alert(1)`)
	assertEqual(t, out, `<p>ok</p>`)
}

func TestSanitizerURIAttributes(t *testing.T) {
	s := NewSanitizer()

	unsafeHrefs := []string{
		`javascript:alert(1)`,
		`JaVaScRiPt:alert(1)`,
		` javascript:alert(1)`,
		"java\tscript:alert(1)",
		"java\nscript:alert(1)",
		`jav&#x09;ascript:alert(1)`,
		`&#106;avascript:alert(1)`,
		`javascript&#58;alert(1)`,
		`jav&#97;script:alert(1)`,
		`%20javascript:alert(1)`,
		`%09javascript:alert(1)`,
		`java%0ascript:alert(1)`,
		`java%00script:alert(1)`,
		`%6a%61%76%61%73%63%72%69%70%74:alert(1)`,
		`%256a%2561%2576%2561%2573%2563%2572%2569%2570%2574:alert(1)`,
		`vbscript:msgbox(1)`,
		`data:text/html;base64,PHNjcmlwdD4=`,
		`mailto:someone@example.com`,
		`ftp://example.com/a`,
		`file:///etc/passwd`,
		`http:example.com`,
		`https:/example.com`,
		`foo:bar`,
		``,
		`   `,
	}
	for _, href := range unsafeHrefs {
		t.Run("unsafe_href", func(t *testing.T) {
			out := s.Sanitize(`<a href="` + href + `">x</a>`)
			assertEqual(t, out, `<a>x</a>`)
		})
	}

	safeHrefs := []string{
		`https://example.com/a?b=1&amp;c=2`,
		`/relative/path?x=1&amp;y=2`,
		`relative/path`,
		`#fragment`,
		`//cdn.example/a`,
		`HTTP://EXAMPLE.COM/A`,
		`%68%74%74%70%73%3A%2F%2Fexample.com`,
	}
	for _, href := range safeHrefs {
		out := s.Sanitize(`<a href="` + href + `" title="T" rel="noopener">x</a>`)
		assertEqual(t, out, `<a href="`+href+`" title="T" rel="noopener">x</a>`)
	}

	// 重复属性只看第一个；第一个不安全就不输出 href，防止浏览器/解析器属性选择不一致。
	assertEqual(t, s.Sanitize(`<a href="https://ok.example" href="javascript:alert(1)">x</a>`), `<a href="https://ok.example">x</a>`)
	assertEqual(t, s.Sanitize(`<a href="javascript:alert(1)" href="https://ok.example">x</a>`), `<a>x</a>`)
	assertEqual(t, s.Sanitize(`<a href="javascript:alert(1)" title="T" rel="noopener">x</a>`), `<a title="T" rel="noopener">x</a>`)

	// a 的事件/目标属性剥离；安全 href 保留。
	assertEqual(t, s.Sanitize(`<A HREF="https://ok.example" OnClick="x" target="_blank" ping="https://x">ok</A>`),
		`<a href="https://ok.example">ok</a>`)

	unsafeImgSrcs := []string{
		`javascript:alert(1)`, `JaVaScRiPt:alert(1)`, " java\tscript:alert(1)",
		`jav&#x09;ascript:alert(1)`, `%6a%61%76%61%73%63%72%69%70%74:alert(1)`,
		`data:image/png;base64,AAAA`, `data:image/svg+xml;base64,PHN2Zz4=`,
		`vbscript:msgbox(1)`, `ftp://img.example/a.png`, `mailto:a@b.c`,
		`https:/img.example/a.png`, ``, `   `,
	}
	for _, src := range unsafeImgSrcs {
		t.Run("unsafe_img_src", func(t *testing.T) {
			assertEqual(t, s.Sanitize(`<img src="`+src+`" alt="bad" title="T" onerror="x">`), `bad`)
		})
	}
	assertEqual(t, s.Sanitize(`<img alt="x">`), `x`)
	assertEqual(t, s.Sanitize(`<img alt="&lt;script&gt;alert(1)&lt;/script&gt;">`), `&lt;script&gt;alert(1)&lt;/script&gt;`)
	assertEqual(t, s.Sanitize(`<img>`), "")
	assertEqual(t, s.Sanitize(`<img src="/a.png" alt="A" title="T" onerror="x" style="x">`), `<img src="/a.png" alt="A" title="T">`)
	// 重复 src 同样以第一个为准。
	assertEqual(t, s.Sanitize(`<img src="/ok.png" src="https://evil.example/x.png" alt="dup">`), `<img src="/ok.png" alt="dup">`)
	assertEqual(t, s.Sanitize(`<img src="javascript:alert(1)" src="/ok.png" alt="dup">`), `dup`)
}

func TestSanitizerExternalImagesResolvedOrDowngraded(t *testing.T) {
	type call struct{ src, alt string }
	var calls []call
	fn := func(src, alt string) string {
		calls = append(calls, call{src, alt})
		if strings.Contains(src, "blocked") {
			return ""
		}
		return `<img src="https://cdn.example/final.png" alt="` + html.EscapeString(alt) + `" referrerpolicy="no-referrer" loading="lazy" decoding="async">`
	}
	s := NewSanitizer(WithExternalImages(fn))

	// 本地相对图片不触发回调，保留候选的安全属性并剥离事件/额外属性。
	localIn := `<img src="/local.png" alt="本地" title="T" class="c" loading="lazy" onerror="x">`
	assertEqual(t, s.Sanitize(localIn), `<img src="/local.png" alt="本地" title="T">`)
	if len(calls) != 0 {
		t.Fatalf("local image must not invoke external callback, got %#v", calls)
	}

	external := []struct {
		in       string
		wantSrc  string
		wantAlt  string
		wantHTML string
	}{
		{`<img src="https://img.example/a.png" alt="外链图">`, "https://img.example/a.png", "外链图", `<img src="https://cdn.example/final.png" alt="外链图" referrerpolicy="no-referrer" loading="lazy" decoding="async">`},
		{`<img src="HTTP://IMG.EXAMPLE/A.PNG" alt="大写">`, "HTTP://IMG.EXAMPLE/A.PNG", "大写", `<img src="https://cdn.example/final.png" alt="大写" referrerpolicy="no-referrer" loading="lazy" decoding="async">`},
		{`<img src="//cdn.example/a.png" alt="协议相对">`, "//cdn.example/a.png", "协议相对", `<img src="https://cdn.example/final.png" alt="协议相对" referrerpolicy="no-referrer" loading="lazy" decoding="async">`},
		{`<img src="\\cdn.example\a.png" alt="反斜杠">`, `\\cdn.example\a.png`, "反斜杠", `<img src="https://cdn.example/final.png" alt="反斜杠" referrerpolicy="no-referrer" loading="lazy" decoding="async">`},
		{`<img src="&#92;&#92;cdn.example/a.png" alt="实体反斜杠">`, `\\cdn.example/a.png`, "实体反斜杠", `<img src="https://cdn.example/final.png" alt="实体反斜杠" referrerpolicy="no-referrer" loading="lazy" decoding="async">`},
		{`<img src="%2f%2fcdn.example/a.png" alt="编码协议相对">`, `%2f%2fcdn.example/a.png`, "编码协议相对", `<img src="https://cdn.example/final.png" alt="编码协议相对" referrerpolicy="no-referrer" loading="lazy" decoding="async">`},
		{`<img src="https%3A%2F%2Fcdn.example%2Fa.png" alt="编码协议">`, `https%3A%2F%2Fcdn.example%2Fa.png`, "编码协议", `<img src="https://cdn.example/final.png" alt="编码协议" referrerpolicy="no-referrer" loading="lazy" decoding="async">`},
		{`<img src="https://img.example/a.png?x=1&amp;y=2" alt="查询">`, `https://img.example/a.png?x=1&y=2`, "查询", `<img src="https://cdn.example/final.png" alt="查询" referrerpolicy="no-referrer" loading="lazy" decoding="async">`},
	}
	for _, tc := range external {
		calls = calls[:0]
		out := s.Sanitize(tc.in)
		assertEqual(t, out, tc.wantHTML)
		if len(calls) != 1 || calls[0].src != tc.wantSrc || calls[0].alt != tc.wantAlt {
			t.Fatalf("callback args for %q = %#v, want src=%q alt=%q", tc.in, calls, tc.wantSrc, tc.wantAlt)
		}
	}

	// 回调拒绝（空串）→ 降级为转义 alt；alt 为空 → 删除图片。
	calls = calls[:0]
	assertEqual(t, s.Sanitize(`<img src="https://blocked.example/a.png" alt="拒绝 &amp; &lt;x&gt;">`), `拒绝 &amp; &lt;x&gt;`)
	if len(calls) != 1 || calls[0].alt != "拒绝 & <x>" {
		t.Fatalf("unexpected callback args for rejected image: %#v", calls)
	}
	assertEqual(t, s.Sanitize(`<img src="https://blocked.example/a.png" alt="">`), "")

	// 不安全的协议永远不进入回调，即使它是外链形态。
	calls = calls[:0]
	for _, in := range []string{
		`<img src="javascript:alert(1)" alt="bad">`,
		`<img src="data:image/png;base64,AAAA" alt="bad">`,
		`<img src="vbscript:x" alt="bad">`,
		`<img src="ftp://img.example/a.png" alt="bad">`,
		`<img src="https:/img.example/a.png" alt="bad">`,
		`<img src="file:///etc/passwd" alt="bad">`,
	} {
		assertEqual(t, s.Sanitize(in), `bad`)
	}
	if len(calls) != 0 {
		t.Fatalf("unsafe URLs must not reach external callback, got %#v", calls)
	}

	// 无 src、空 src：不调用回调，直接降级。
	for _, in := range []string{`<img alt="no src">`, `<img src="" alt="empty">`, `<img src="   " alt="blank">`} {
		out := s.Sanitize(in)
		assertNotContains(t, out, "<img")
		if in == `<img alt="no src">` {
			assertEqual(t, out, "no src")
		} else if in == `<img src="" alt="empty">` {
			assertEqual(t, out, "empty")
		}
	}
	assertEqual(t, s.Sanitize(`<img>`), "")

	// 回调 panic 被隔离为拒绝并降级。
	ps := NewSanitizer(WithExternalImages(func(string, string) string { panic("boom") }))
	assertEqual(t, ps.Sanitize(`<img src="https://img.example/a.png" alt="恐慌">`), `恐慌`)

	// 未注入回调 / 回调为 nil / 零值 Sanitizer 都按默认拒绝外链处理。
	for _, ss := range []*Sanitizer{NewSanitizer(), NewSanitizer(WithExternalImages(nil)), {}} {
		assertEqual(t, ss.Sanitize(`<img src="https://img.example/a.png" alt="默认降级">`), `默认降级`)
		assertEqual(t, ss.Sanitize(`<img src="//img.example/a.png" alt="协议相对降级">`), `协议相对降级`)
	}
}

func TestSanitizerExternalCallbackArgumentsAndEscaping(t *testing.T) {
	var gotSrc, gotAlt string
	s := NewSanitizer(WithExternalImages(func(src, alt string) string {
		gotSrc, gotAlt = src, alt
		return ""
	}))
	out := s.Sanitize(`<img src="https://img.example/a.png?x=1&amp;y=2" alt="a &lt;b&gt; &amp; c">`)
	assertEqual(t, out, `a &lt;b&gt; &amp; c`)
	assertEqual(t, gotSrc, `https://img.example/a.png?x=1&y=2`)
	assertEqual(t, gotAlt, `a <b> & c`)

	// 回调返回已转义完整标签时保留其安全属性；alt 由回调自行转义。
	s = NewSanitizer(WithExternalImages(func(src, alt string) string {
		return `<img src="https://cdn.example/final.png" alt="` + html.EscapeString(alt) + `" referrerpolicy="no-referrer" loading="lazy" decoding="async">`
	}))
	out = s.Sanitize(`<img src="https://img.example/a.png" alt="a &lt;b&gt; &amp; c">`)
	assertContains(t, out, `<img src="https://cdn.example/final.png" alt="a &lt;b&gt; &amp; c" referrerpolicy="no-referrer" loading="lazy" decoding="async">`)
}

func TestSanitizerValidatesExternalCallbackTag(t *testing.T) {
	const original = `<img src="https://img.example/a.png" alt="ALT">`
	validFull := `<img src="https://cdn.example/final.png" alt="ALT" title="T" class="ext-img" referrerpolicy="no-referrer" loading="lazy" decoding="async">`
	cases := []struct {
		name string
		tag  string
		want string
	}{
		{"valid full tag", validFull, validFull},
		{"strips event and style attributes", `<img src="https://cdn.example/x.png" onerror="alert(1)" style="color:red" unknown="y">`, `<img src="https://cdn.example/x.png">`},
		{"keeps allowed presentation attributes only", `<img src="https://cdn.example/x.png" loading="eager" decoding="sync" referrerpolicy="no-referrer" onfocus="x">`, `<img src="https://cdn.example/x.png" loading="eager" decoding="sync" referrerpolicy="no-referrer">`},
		{"invalid enum value stripped", `<img src="https://cdn.example/x.png" loading="bogus">`, `<img src="https://cdn.example/x.png">`},
		{"invalid class value stripped", `<img src="https://cdn.example/x.png" class="a/b">`, `<img src="https://cdn.example/x.png">`},
		{"uppercase canonicalized", `<IMG SRC="https://cdn.example/x.png" ALT="U">`, `<img src="https://cdn.example/x.png" alt="U">`},
		{"entities canonicalized", `<img src="https://cdn.example/x.png" alt="a &lt;b&gt; &amp; c">`, `<img src="https://cdn.example/x.png" alt="a &lt;b&gt; &amp; c">`},
		{"allows local proxy tag", `<img src="/proxy.png" alt="P">`, `<img src="/proxy.png" alt="P">`},
		{"rejects script tag", `<script>alert(1)</script>`, `ALT`},
		{"rejects img followed by script", `<img src="https://cdn.example/x.png"><script>alert(1)</script>`, `ALT`},
		{"rejects img followed by text", `<img src="https://cdn.example/x.png">injected`, `ALT`},
		{"rejects div wrapper", `<div><img src="https://cdn.example/x.png"></div>`, `ALT`},
		{"rejects plain text", `hello`, `ALT`},
		{"rejects empty", ``, `ALT`},
		{"rejects whitespace", "   \n\t", `ALT`},
		{"rejects javascript src", `<img src="javascript:alert(1)">`, `ALT`},
		{"rejects obfuscated javascript src", `<img src="jav&#x09;ascript:alert(1)">`, `ALT`},
		{"rejects data src", `<img src="data:image/png;base64,AAAA">`, `ALT`},
		{"rejects missing src", `<img alt="ALT2">`, `ALT`},
		{"rejects empty src", `<img src="">`, `ALT`},
		{"rejects malformed attribute", `<img src="https://cdn.example/x.png" alt="unterminated>`, `ALT`},
		{"rejects closing tag injection", `<img src="https://cdn.example/x.png"></img><img src="x">`, `ALT`},
		{"rejects extra closing img", `<img src="https://cdn.example/x.png"></img>`, `ALT`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := NewSanitizer(WithExternalImages(func(string, string) string { return tc.tag }))
			assertEqual(t, s.Sanitize(original), tc.want)
		})
	}
}

func TestSanitizerXSSPayloadCorpus(t *testing.T) {
	s := NewSanitizer(WithExternalImages(func(string, string) string { return "" }))
	payloads := []string{
		`<script>alert(1)</script>`,
		`<SCRIPT SRC="https://evil.example/x.js"></SCRIPT>`,
		`<img src=x onerror=alert(1)>`,
		`<img src="javascript:alert(1)" alt="x">`,
		`<img src="data:image/svg+xml;base64,PHN2Zz4=" alt="x">`,
		`<a href="javascript:alert(1)">x</a>`,
		`<a href="jav&#x09;ascript:alert(1)">x</a>`,
		`<a href="&#106;avascript:alert(1)">x</a>`,
		`<a href="%20javascript:alert(1)">x</a>`,
		`<a href="java%0ascript:alert(1)">x</a>`,
		`<a href="vbscript:msgbox(1)">x</a>`,
		`<a href="data:text/html;base64,PHNjcmlwdD4=">x</a>`,
		`<a href="javascript:alert(1)" onclick="alert(2)">x</a>`,
		`<svg onload=alert(1)><script>alert(2)</script></svg>`,
		`<math><mtext><img src=x onerror=alert(1)></mtext></math>`,
		`<iframe srcdoc="<script>alert(1)</script>"></iframe>`,
		`<object data="javascript:alert(1)"></object>`,
		`<embed src="data:text/html,<script>alert(2)</script>">`,
		`<form action="javascript:alert(1)"><button formaction="javascript:alert(2)">x</button><input type=submit></form>`,
		`<video><source onerror=alert(1)></video>`,
		`<audio src=x onerror=alert(1)></audio>`,
		`<details open ontoggle=alert(1)>x</details>`,
		`<div style="background:url(javascript:alert(1))" onclick="x">x</div>`,
		`<base href="javascript:alert(1)">`,
		`<meta http-equiv="refresh" content="0;url=javascript:alert(1)">`,
		`<link rel="stylesheet" href="javascript:alert(1)">`,
		`<style>@import url(javascript:alert(1));</style>`,
		`<!--<script>alert(1)</script>-->`,
		`<?xml-stylesheet href="javascript:alert(1)"?>`,
		`<scr<script>ipt>alert(1)</script>`,
		`<IMG SRC=JaVaScRiPt:alert(1) ALT=x>`,
		`<a href="https://ok.example" onclick="alert(1)">x</a><a href="java\nscript:alert(1)">nl</a>`,
	}
	forbidden := []string{
		"<script", "</script", "<iframe", "<object", "<embed", "<form", "<input", "<button",
		"<textarea", "<select", "<link", "<meta", "<base", "<video", "<audio", "<svg", "<math",
		"onerror=", "onclick=", "onload=", "onmouseover=", "onfocus=", "ontoggle=", "onblur=",
		"style=", "javascript:", "vbscript:", "data:text/html", "srcdoc=", "formaction=",
	}
	for _, in := range payloads {
		out := s.Sanitize(in)
		assertNotContains(t, out, forbidden...)
	}
	// 安全的强调文本和相对链接仍应正常保留。
	assertEqual(t, s.Sanitize(`<a href="/ok" onclick="x">ok</a><strong>hi</strong><script>bad()</script>`), `<a href="/ok">ok</a><strong>hi</strong>`)
	// 实体编码的伪标签只会作为文本保留。
	assertContains(t, s.Sanitize(`&lt;script&gt;alert(1)&lt;/script&gt;`), `&lt;script&gt;`)
}

func TestSanitizerCandidateStructuresPreserved(t *testing.T) {
	s := NewSanitizer()
	in := `<div class="callout callout-note"><div class="callout-title">标题</div><div class="callout-content"><p>正文 <span class="tex-inline">|x|</span></p></div></div>` +
		`<div class="table-wrap"><table><thead><tr><th>a</th></tr></thead><tbody><tr><td><span class="tex-inline">a&lt;b</span></td></tr></tbody></table></div>` +
		`<pre><code class="language-go">fmt.Println(&#34;|&#34;)</code></pre><div class="tex-block">a\nb</div>`
	assertEqual(t, s.Sanitize(in), in)

	// 空/纯空白、零值与 nil 接收者都安全。
	for _, in := range []string{"", "   \n\t "} {
		assertEqual(t, s.Sanitize(in), "")
	}
	var zero Sanitizer
	assertEqual(t, zero.Sanitize(`<p onclick="x">ok</p><script>bad()</script>`), `<p>ok</p>`)
	var nilSanitizer *Sanitizer
	assertEqual(t, nilSanitizer.Sanitize(`<script>bad()</script><p>ok</p>`), `<p>ok</p>`)
	assertEqual(t, nilSanitizer.Sanitize(`a &amp; &lt;b&gt;`), `a &amp; &lt;b&gt;`)
	// 只有注释/危险内容时返回空串。
	assertEqual(t, s.Sanitize(`<!-- only comment -->`), "")
}
