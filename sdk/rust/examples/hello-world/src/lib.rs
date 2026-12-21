//! Rust L3 Wasm hello-world 示例（wasm32-unknown-unknown，零宿主能力）。
use myblog_wasm_sdk as sdk;

/// 宿主按 ABI 调用 alloc(size) 获取线性内存输入缓冲区；保持分配存活到实例结束。
#[no_mangle]
pub extern "C" fn alloc(size: u32) -> u32 {
    let buf = vec![0u8; size as usize].into_boxed_slice();
    let ptr = buf.as_ptr() as u32;
    std::mem::forget(buf);
    ptr
}

/// 导出 front_footer 钩子：(input_ptr,input_len) -> packed i64 JSON `{"html":...}`。
#[no_mangle]
pub extern "C" fn hook_front_footer(input_ptr: u32, input_len: u32) -> u64 {
    let mut site = String::from("My-Blog");
    if input_ptr != 0 && input_len > 0 && input_len <= 65536 {
        let raw = unsafe { std::slice::from_raw_parts(input_ptr as *const u8, input_len as usize) };
        if let Ok(text) = std::str::from_utf8(raw) {
            // 极简提取，不引入 JSON 依赖；上下文只是站点名等只读字段。
            if let Some(start) = text.find("\"site_name\":\"") {
                let rest = &text[start + "\"site_name\":\"".len()..];
                if let Some(end) = rest.find('"') {
                    let candidate = &rest[..end];
                    if !candidate.is_empty() && candidate.len() <= 128 {
                        site = sdk::html_escape(candidate);
                    }
                }
            }
        }
    }
    let html = format!(
        "<div class=\"wasm-hello rust\"><p>Hello from Rust Wasm!</p><p>{}</p></div>",
        site
    );
    sdk::emit_html(&html)
}
