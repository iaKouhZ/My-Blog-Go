// L3 Wasm hello-world 示例：仅使用基础 JSON ABI 与宿主上下文，不声明任何能力。
import { emitHtml, htmlEscape, jsonGetString, parseJsonResult } from "../myblog";
import { alloc } from "../myblog";
export { alloc };

export function hook_front_footer(inputPtr: usize, inputLen: i32): i64 {
  let siteName = "My-Blog";
  if (inputPtr != 0 && inputLen > 0 && inputLen <= 65536) {
    let input = String.UTF8.decodeUnsafe(inputPtr, inputLen);
    let parsed = parseJsonResult(input);
    if (parsed.ok) {
      siteName = jsonGetString(parsed.value, "site_name", siteName);
    }
  }
  let html = "<div class=\"wasm-hello\"><p>Hello from AssemblyScript Wasm!</p><p>" + htmlEscape(siteName) + "</p></div>";
  return emitHtml(html);
}
