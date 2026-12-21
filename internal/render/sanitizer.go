package render

import (
	"html"
	"regexp"
	"strings"

	"github.com/microcosm-cc/bluemonday"
)

// allowedTags 与 PHP Markdown::sanitize 的标签白名单逐项对齐；不在名单内的标签会被解包（保留文本/子节点）。
var allowedTags = []string{
	"p", "br", "hr", "h1", "h2", "h3", "h4", "h5", "h6",
	"blockquote", "pre", "code", "ul", "ol", "li",
	"em", "strong", "b", "i", "del", "s", "sup", "sub",
	"table", "thead", "tbody", "tr", "th", "td",
	"a", "img", "span", "div", "figure", "figcaption",
}

// dangerousContentTags 是 PHP 危险标签表中带闭合体的部分：连同后代一起移除。
// input/link/meta/base/embed 是空元素，没有可保留的内容，只要不放进白名单就会删掉开始标签，
// 不能加入 SkipElementsContent，否则 bluemonday 会因等不到闭合标签而吞掉后续全部正文。
var dangerousContentTags = []string{
	"script", "style", "iframe", "object", "form", "button", "textarea", "select", "video", "audio",
}

// ExternalImageFunc 由应用注入（通常封装 extmedia 白名单策略），为外链图片发放最终 <img> 标签。
// src 与 alt 已由内核从候选 HTML 解码为原始文本；src 可能是协议相对或 http(s) 地址，且已经过反斜杠归一分类。
// 返回空串表示拒绝，内核将把图片降级为 alt 纯文本（alt 为空则删除）。
// 返回非空时必须是单个已正确转义的完整 <img ...> 标签；内核不会直接信任它，而会再次白名单过滤，
// 只保留本函数校验通过的标签，其余情况同样降级，防止被劫持的回调注入任意 HTML。
type ExternalImageFunc func(src, alt string) string

// SanitizerOption 用于在构造 Sanitizer 时注入外链图片策略等选项。
type SanitizerOption func(*Sanitizer)

// WithExternalImages 设置外链图片解析回调；不设置或传 nil 时所有外链图片都降级为 alt 文本，
// 与 PHP 默认关闭外链图片（未授权即降级）的安全默认值一致。
func WithExternalImages(fn ExternalImageFunc) SanitizerOption {
	return func(s *Sanitizer) {
		s.externalImages = fn
	}
}

// Sanitizer 是富文本输出的统一消毒器：bluemonday 严格白名单过滤后，再执行 URL 属性复检与外链图片降级。
// 它是可并发复用的：构造完成后内部策略只读，不在 Sanitize 中修改任何共享状态。
type Sanitizer struct {
	contentPolicy  *bluemonday.Policy
	externalPolicy *bluemonday.Policy
	externalImages ExternalImageFunc
}

var (
	loadingRE        = regexp.MustCompile(`^(lazy|eager)$`)
	decodingRE       = regexp.MustCompile(`^(sync|async|auto)$`)
	referrerPolicyRE = regexp.MustCompile(`^(no-referrer|no-referrer-when-downgrade|origin|origin-when-cross-origin|same-origin|strict-origin|strict-origin-when-cross-origin|unsafe-url)$`)
	externalClassRE  = regexp.MustCompile(`^[A-Za-z0-9 _-]+$`)
	defaultSanitizer = NewSanitizer()
)

// NewSanitizer 构造统一消毒器。它不使用任何“已消毒直出”开关：
// 候选 HTML 必须先经过内容白名单，再经过 URL 复检和可选的外链图片回调校验。
func NewSanitizer(opts ...SanitizerOption) *Sanitizer {
	s := &Sanitizer{}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}

	// 内容白名单：标签/属性与 PHP 一致；href/src 暂不在 bluemonday 层按 net/url 规则过滤，
	// 因为本项目的安全判定还包含多轮百分号解码、控制字符剔除和反斜杠归一，统一在 rewriteTags 中执行。
	p := bluemonday.NewPolicy()
	p.AllowElements(allowedTags...)
	p.AllowNoAttrs().OnElements(allowedTags...)
	p.AllowAttrs("href", "title", "rel").OnElements("a")
	p.AllowAttrs("src", "alt", "title").OnElements("img")
	p.AllowAttrs("class").OnElements("code", "pre", "span", "div")
	p.RequireParseableURLs(false)
	p.SkipElementsContent(dangerousContentTags...)
	// bluemonday 默认还会整段吞掉 title/noscript/frame 等未在白名单中的内容；
	// PHP 对不在危险标签表内的未知标签只解包保留子节点/文本，这里恢复同样的解包语义（标签本身仍被删除）。
	p.AllowElementsContent("title", "noscript", "noembed", "noframes", "nostyle", "frame", "frameset")
	s.contentPolicy = p

	// 外链图片回调产物专用策略：只允许单个 img 与内核认可的属性。
	// 除 PHP ExternalMedia::imgTag 输出的 referrerpolicy/loading/decoding 外还容忍 class，
	// 但所有属性值都受枚举或字符集约束，src 仍会在下面做安全 URL 与空值复检。
	ep := bluemonday.NewPolicy()
	ep.AllowElements("img")
	ep.AllowNoAttrs().OnElements("img")
	ep.AllowAttrs("src", "alt", "title").OnElements("img")
	ep.AllowAttrs("loading").Matching(loadingRE).OnElements("img")
	ep.AllowAttrs("decoding").Matching(decodingRE).OnElements("img")
	ep.AllowAttrs("referrerpolicy").Matching(referrerPolicyRE).OnElements("img")
	ep.AllowAttrs("class").Matching(externalClassRE).OnElements("img")
	ep.RequireParseableURLs(false)
	ep.SkipElementsContent(dangerousContentTags...)
	s.externalPolicy = ep
	return s
}

// Sanitize 返回经过统一消毒的 HTML 片段；空串或纯空白输入返回空串。
// 处理顺序：bluemonday 白名单（危险标签连内容删除、未知标签解包、未知属性剥离）→
// 复检 a[href] 并重写 a/img 标签 → 外链/缺 src/不安全 URL 的 img 降级为转义后的 alt 文本。
// 该方法是内核唯一信任的富文本出口，调用方不需要、也不允许再做“已消毒”判断。
func (s *Sanitizer) Sanitize(input string) string {
	if s == nil {
		s = defaultSanitizer
	}
	if s.contentPolicy == nil || s.externalPolicy == nil {
		// 零值 Sanitizer 未经过构造器：用同一回调重建策略，避免 nil 解引用，同时不降低安全水位。
		s = NewSanitizer(WithExternalImages(s.externalImages))
	}
	if strings.TrimSpace(input) == "" {
		return ""
	}
	// 第一阶段：bluemonday 输出的是规范化 HTML（文本中的 '<' 已转义、属性值已转义、注释已删除），
	// 因此后续可以安全地按 '<' ... '>' 扫描开始标签并重建 a/img。
	canonical := s.contentPolicy.Sanitize(input)
	if canonical == "" {
		return ""
	}
	return s.rewriteTags(canonical)
}

// rewriteTags 在 bluemonday 规范化产物上重建 a 与 img 开始标签，其余字节原样复制。
func (s *Sanitizer) rewriteTags(mid string) string {
	var out strings.Builder
	out.Grow(len(mid))
	for i := 0; i < len(mid); {
		lt := strings.IndexByte(mid[i:], '<')
		if lt < 0 {
			out.WriteString(mid[i:])
			break
		}
		lt += i
		out.WriteString(mid[i:lt])
		gtRel := strings.IndexByte(mid[lt:], '>')
		if gtRel < 0 {
			// 规范化产物不应出现未闭合的 '<'，保守起见原样输出的同时依赖其已被转义的事实；此处直接截断更安全。
			out.WriteString(html.EscapeString(mid[lt:]))
			break
		}
		gt := lt + gtRel
		tag := mid[lt+1 : gt]
		if handled, replacement := s.rewriteStartTag(tag); handled {
			out.WriteString(replacement)
		} else {
			out.WriteString(mid[lt : gt+1])
		}
		i = gt + 1
	}
	return out.String()
}

// rewriteStartTag 识别并重建 a/img 开始标签；返回 handled=false 表示保持原样。
func (s *Sanitizer) rewriteStartTag(tag string) (bool, string) {
	name, rest, ok := splitTagName(tag)
	if !ok {
		return false, ""
	}
	name = strings.ToLower(name)
	if name != "a" && name != "img" {
		return false, ""
	}
	attrs, ok := parseTagAttrs(rest)
	if !ok {
		// 规范化产物理论上必可解析；万一解析失败，丢弃 a 的全部属性或整张图片，绝不原样放行。
		if name == "a" {
			return true, "<a>"
		}
		return true, ""
	}
	if name == "a" {
		return true, rebuildAnchor(attrs)
	}
	return true, s.rebuildImage(attrs)
}

// rebuildAnchor 只保留安全 href 与 title/rel；href 不安全时丢弃 href 但保留链接元素（与 PHP 先删属性再输出一致）。
func rebuildAnchor(attrs []tagAttr) string {
	var b strings.Builder
	b.WriteString("<a")
	seenHref, seenTitle, seenRel := false, false, false
	for _, at := range attrs {
		switch at.key {
		case "href":
			if seenHref {
				continue
			}
			seenHref = true
			if !IsSafeURL(at.val) {
				continue
			}
			writeAttr(&b, "href", at.val)
		case "title":
			if seenTitle {
				continue
			}
			seenTitle = true
			writeAttr(&b, "title", at.val)
		case "rel":
			if seenRel {
				continue
			}
			seenRel = true
			writeAttr(&b, "rel", at.val)
		}
	}
	b.WriteByte('>')
	return b.String()
}

// rebuildImage 执行图片的统一出口策略：无 src/不安全 URL → alt；外链 → 回调并校验产物；本地相对地址保留。
func (s *Sanitizer) rebuildImage(attrs []tagAttr) string {
	var src, alt, title string
	hasSrc, hasAlt, hasTitle := false, false, false
	for _, at := range attrs {
		switch at.key {
		case "src":
			if !hasSrc {
				src, hasSrc = at.val, true
			}
		case "alt":
			if !hasAlt {
				alt, hasAlt = at.val, true
			}
		case "title":
			if !hasTitle {
				title, hasTitle = at.val, true
			}
		}
	}
	if !hasSrc || src == "" || !IsSafeURL(src) {
		return degradeImage(alt)
	}
	if IsExternalImageURL(src) {
		if s.externalImages == nil {
			return degradeImage(alt)
		}
		tag := callExternalImage(s.externalImages, src, alt)
		if safe := s.validateExternalTag(tag); safe != "" {
			return safe
		}
		return degradeImage(alt)
	}
	var b strings.Builder
	b.WriteString("<img")
	writeAttr(&b, "src", src)
	if hasAlt {
		writeAttr(&b, "alt", alt)
	}
	if hasTitle {
		writeAttr(&b, "title", title)
	}
	b.WriteByte('>')
	return b.String()
}

// degradeImage 把无法安全输出的图片降级为纯文本：alt 为空则删除，否则输出转义后的 alt。
func degradeImage(alt string) string {
	if alt == "" {
		return ""
	}
	return html.EscapeString(alt)
}

// callExternalImage 隔离应用回调的 panic；任何异常都按拒绝处理并降级，不影响整页渲染。
func callExternalImage(fn ExternalImageFunc, src, alt string) (tag string) {
	defer func() {
		if recover() != nil {
			tag = ""
		}
	}()
	return fn(src, alt)
}

// validateExternalTag 对回调返回值做二次白名单过滤；只有结果仍恰好是单个带安全 src 的 img 标签时才接受。
func (s *Sanitizer) validateExternalTag(tag string) string {
	raw := strings.TrimSpace(tag)
	if raw == "" {
		return ""
	}
	// 先要求回调原始产物在首个 '>' 后没有任何额外内容（含额外标签/文本），再进行白名单过滤；
	// 这样 "<img …><script>…" 之类夹带会被整条拒绝并降级，而不是只取其中看起来安全的部分。
	rawGT := strings.IndexByte(raw, '>')
	if rawGT < 0 || strings.TrimSpace(raw[rawGT+1:]) != "" {
		return ""
	}
	cleaned := strings.TrimSpace(s.externalPolicy.Sanitize(raw))
	if !strings.HasPrefix(cleaned, "<img") {
		return ""
	}
	gt := strings.IndexByte(cleaned, '>')
	if gt < 0 || strings.TrimSpace(cleaned[gt+1:]) != "" {
		return ""
	}
	name, rest, ok := splitTagName(cleaned[1:gt])
	if !ok || strings.ToLower(name) != "img" {
		return ""
	}
	attrs, ok := parseTagAttrs(rest)
	if !ok {
		return ""
	}
	hasSafeSrc := false
	for _, at := range attrs {
		if at.key == "src" {
			if at.val == "" || !IsSafeURL(at.val) {
				return ""
			}
			hasSafeSrc = true
			break
		}
	}
	if !hasSafeSrc {
		return ""
	}
	for _, at := range attrs {
		switch at.key {
		case "src", "alt", "title", "loading", "decoding", "referrerpolicy", "class":
		default:
			// 理论上已被 externalPolicy 剥离；这里再守一道，防止策略配置失误把未知属性带出去。
			return ""
		}
	}
	return cleaned[:gt+1]
}

// tagAttr 表示规范化开始标签中的一个属性，val 已做 HTML 实体解码。
type tagAttr struct {
	key string
	val string
}

func isHTMLSpace(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '\f':
		return true
	}
	return false
}

// splitTagName 拆分开始标签内容为小写前的标签名与剩余属性片段。
func splitTagName(tag string) (name, rest string, ok bool) {
	if tag == "" || tag[0] == '/' || tag[0] == '!' || tag[0] == '?' {
		return "", "", false
	}
	i := 0
	for i < len(tag) && !isHTMLSpace(tag[i]) && tag[i] != '/' && tag[i] != '>' {
		i++
	}
	if i == 0 {
		return "", "", false
	}
	return tag[:i], tag[i:], true
}

// parseTagAttrs 解析 bluemonday/x-net-html 规范化后的属性表（双引号、值已转义）。
// 容忍首尾空白、自闭合斜杠与无值属性；遇到不成对引号等异常返回 false，由调用方走降级分支。
func parseTagAttrs(rest string) ([]tagAttr, bool) {
	s := strings.TrimSpace(rest)
	if strings.HasSuffix(s, "/") {
		s = strings.TrimSpace(strings.TrimSuffix(s, "/"))
	}
	attrs := make([]tagAttr, 0, 4)
	for i := 0; i < len(s); {
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '=' {
			i++
		}
		if start == i {
			return nil, false
		}
		key := strings.ToLower(s[start:i])
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		val := ""
		if i < len(s) && s[i] == '=' {
			i++
			for i < len(s) && isHTMLSpace(s[i]) {
				i++
			}
			if i >= len(s) {
				return nil, false
			}
			if s[i] == '"' || s[i] == '\'' {
				quote := s[i]
				i++
				vs := i
				for i < len(s) && s[i] != quote {
					i++
				}
				if i >= len(s) {
					return nil, false
				}
				val = html.UnescapeString(s[vs:i])
				i++
			} else {
				vs := i
				for i < len(s) && !isHTMLSpace(s[i]) {
					i++
				}
				val = html.UnescapeString(s[vs:i])
			}
		}
		attrs = append(attrs, tagAttr{key: key, val: val})
	}
	return attrs, true
}

// writeAttr 以双引号形式写回属性；html.EscapeString 与 x/net/html 的转义规则一致，足够防御属性逃逸。
func writeAttr(b *strings.Builder, key, val string) {
	b.WriteByte(' ')
	b.WriteString(key)
	b.WriteString(`="`)
	b.WriteString(html.EscapeString(val))
	b.WriteByte('"')
}
