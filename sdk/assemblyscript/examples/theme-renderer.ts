// theme-renderer 示例：演示 Wasm 导出的 render(input_ptr,input_len)->packed(ptr,len) 契约。
// 这是有意精简的 Markdown 子集（标题/段落/粗体/行内代码/围栏代码/无序与有序列表/引用）；
// 输出只是候选 HTML，内核仍会强制 bluemonday 消毒、外链检查与 CSP。生产主题应选用完整解析器或复用 goldmark。
import { alloc, emitHtml, htmlEscape, jsonGetString, parseJsonResult } from "../myblog";
export { alloc };

function isHeadingSpace(c: i32): bool { return c == 32 || c == 9; }

function inlineText(raw: string): string {
  let out = "";
  let i = 0;
  let plainStart = 0;
  while (i < raw.length) {
    let c = raw.charCodeAt(i);
    if (c == 96) {
      let end = raw.indexOf("`", i + 1);
      if (end > i) {
        out += htmlEscape(raw.substring(plainStart, i));
        out += "<code>" + htmlEscape(raw.substring(i + 1, end)) + "</code>";
        i = end + 1;
        plainStart = i;
        continue;
      }
    }
    if (c == 42 && i + 1 < raw.length && raw.charCodeAt(i + 1) == 42) {
      let end = raw.indexOf("**", i + 2);
      if (end > i + 1) {
        out += htmlEscape(raw.substring(plainStart, i));
        out += "<strong>" + inlineText(raw.substring(i + 2, end)) + "</strong>";
        i = end + 2;
        plainStart = i;
        continue;
      }
    }
    i++;
  }
  out += htmlEscape(raw.substring(plainStart));
  return out;
}

function trimCR(s: string): string {
  if (s.length > 0 && s.charCodeAt(s.length - 1) == 13) return s.substring(0, s.length - 1);
  return s;
}

function trimmed(s: string): string {
  let a = 0;
  let b = s.length;
  while (a < b) {
    let c = s.charCodeAt(a);
    if (c == 32 || c == 9 || c == 10 || c == 13) a++;
    else break;
  }
  while (b > a) {
    let c = s.charCodeAt(b - 1);
    if (c == 32 || c == 9 || c == 10 || c == 13) b--;
    else break;
  }
  return s.substring(a, b);
}

function orderedPrefixLength(line: string): i32 {
  let i = 0;
  while (i < line.length && line.charCodeAt(i) >= 48 && line.charCodeAt(i) <= 57) i++;
  if (i > 0 && i + 1 < line.length && line.charCodeAt(i) == 46 && line.charCodeAt(i + 1) == 32) return i + 2;
  return 0;
}

function renderMarkdown(source: string): string {
  let out = "";
  let paragraph = "";
  let paragraphOpen = false;
  let listKind = 0; // 1 ul, 2 ol
  let inCode = false;
  let codeLang = "";
  let codeBody = "";

  let pos = 0;
  let total = source.length;
  if (total == 0) return "";
  while (pos <= total) {
    let nl = source.indexOf("\n", pos);
    let line = "";
    let nextPos = total + 1;
    if (nl < 0) {
      line = trimCR(source.substring(pos));
    } else {
      line = trimCR(source.substring(pos, nl));
      nextPos = nl + 1;
    }

    if (inCode) {
      let tline = trimmed(line);
      if (tline.startsWith("```")) {
        out += "<pre><code" + (codeLang.length > 0 ? " class=\"language-" + htmlEscape(codeLang) + "\"" : "") + ">" + htmlEscape(codeBody) + "</code></pre>\n";
        inCode = false;
        codeBody = "";
        codeLang = "";
      } else {
        codeBody += line + "\n";
      }
      if (nl < 0) break;
      pos = nextPos;
      continue;
    }

    let tline = trimmed(line);
    if (tline.startsWith("```") && (line.length == tline.length)) {
      if (paragraphOpen) {
        out += "<p>" + inlineText(paragraph) + "</p>\n";
        paragraph = "";
        paragraphOpen = false;
      }
      if (listKind != 0) {
        out += listKind == 1 ? "</ul>\n" : "</ol>\n";
        listKind = 0;
      }
      inCode = true;
      codeLang = trimmed(tline.substring(3));
      codeBody = "";
      if (nl < 0) break;
      pos = nextPos;
      continue;
    }

    if (tline.length == 0) {
      if (paragraphOpen) {
        out += "<p>" + inlineText(paragraph) + "</p>\n";
        paragraph = "";
        paragraphOpen = false;
      }
      if (listKind != 0) {
        out += listKind == 1 ? "</ul>\n" : "</ol>\n";
        listKind = 0;
      }
      if (nl < 0) break;
      pos = nextPos;
      continue;
    }

    // ATX 标题（1-6 个 # 后跟空格）
    let hashes = 0;
    while (hashes < line.length && hashes < 7 && line.charCodeAt(hashes) == 35) hashes++;
    if (hashes >= 1 && hashes <= 6 && hashes < line.length && isHeadingSpace(line.charCodeAt(hashes))) {
      if (paragraphOpen) {
        out += "<p>" + inlineText(paragraph) + "</p>\n";
        paragraph = "";
        paragraphOpen = false;
      }
      if (listKind != 0) {
        out += listKind == 1 ? "</ul>\n" : "</ol>\n";
        listKind = 0;
      }
      let level = hashes;
      let text = trimmed(line.substring(hashes + 1));
      out += "<h" + level.toString() + ">" + inlineText(text) + "</h" + level.toString() + ">\n";
      if (nl < 0) break;
      pos = nextPos;
      continue;
    }

    // 无序/有序列表
    let ulPrefix = (line.startsWith("- ") || line.startsWith("* "));
    let olLen = orderedPrefixLength(line);
    if (ulPrefix || olLen > 0) {
      if (paragraphOpen) {
        out += "<p>" + inlineText(paragraph) + "</p>\n";
        paragraph = "";
        paragraphOpen = false;
      }
      let kind = ulPrefix ? 1 : 2;
      if (listKind != kind) {
        if (listKind != 0) out += listKind == 1 ? "</ul>\n" : "</ol>\n";
        out += kind == 1 ? "<ul>\n" : "<ol>\n";
        listKind = kind;
      }
      let text = ulPrefix ? line.substring(2) : line.substring(olLen);
      out += "<li>" + inlineText(trimmed(text)) + "</li>\n";
      if (nl < 0) break;
      pos = nextPos;
      continue;
    }

    // 简单引用行
    if (tline.startsWith("> ")) {
      if (paragraphOpen) {
        out += "<p>" + inlineText(paragraph) + "</p>\n";
        paragraph = "";
        paragraphOpen = false;
      }
      if (listKind != 0) {
        out += listKind == 1 ? "</ul>\n" : "</ol>\n";
        listKind = 0;
      }
      out += "<blockquote><p>" + inlineText(trimmed(tline.substring(2))) + "</p></blockquote>\n";
      if (nl < 0) break;
      pos = nextPos;
      continue;
    }

    if (listKind != 0) {
      out += listKind == 1 ? "</ul>\n" : "</ol>\n";
      listKind = 0;
    }
    paragraph = paragraphOpen ? paragraph + "\n" + line : line;
    paragraphOpen = true;
    if (nl < 0) break;
    pos = nextPos;
  }
  if (inCode) {
    out += "<pre><code" + (codeLang.length > 0 ? " class=\"language-" + htmlEscape(codeLang) + "\"" : "") + ">" + htmlEscape(codeBody) + "</code></pre>\n";
  }
  if (paragraphOpen) out += "<p>" + inlineText(paragraph) + "</p>\n";
  if (listKind != 0) out += listKind == 1 ? "</ul>\n" : "</ol>\n";
  return out;
}

export function render(inputPtr: usize, inputLen: i32): i64 {
  let source = "";
  if (inputPtr != 0 && inputLen > 0 && inputLen <= 1048576) {
    let raw = String.UTF8.decodeUnsafe(inputPtr, inputLen);
    let parsed = parseJsonResult(raw);
    if (parsed.ok) source = jsonGetString(parsed.value, "source", "");
  }
  // 输出包一层明确标记，便于主题样式和验收识别是 Wasm 渲染扩展产物。
  let html = "<div class=\"wasm-renderer-output\">" + renderMarkdown(source) + "</div>\n";
  return emitHtml(html);
}
