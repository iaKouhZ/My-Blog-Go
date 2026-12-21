//! My-Blog Wasm SDK（Rust，`wasm32-unknown-unknown`，无外部 crate）。
//! 宿主 API 全部是 `env` 模块白名单导入；不提供 WASI 能力。

#![allow(dead_code)]

use std::mem;

#[link(wasm_import_module = "env")]
extern "C" {
    #[link_name = "log_write"]
    fn host_log_write(action_ptr: u32, action_len: u32, result_ptr: u32, result_len: u32, detail_ptr: u32, detail_len: u32) -> i32;
    #[link_name = "storage_get"]
    fn host_storage_get(key_ptr: u32, key_len: u32, out_ptr: u32, out_max: u32) -> i32;
    #[link_name = "storage_set"]
    fn host_storage_set(key_ptr: u32, key_len: u32, val_ptr: u32, val_len: u32) -> i32;
    #[link_name = "render_data_get"]
    fn host_render_data_get(name_ptr: u32, name_len: u32, out_ptr: u32, out_max: u32) -> i32;
    #[link_name = "http_fetch"]
    fn host_http_fetch(req_ptr: u32, req_len: u32, resp_ptr: u32, resp_max: u32) -> i32;
    #[link_name = "time_now"]
    fn host_time_now() -> i64;
}

/// 返回 ABI v1 的打包指针/长度（低 32 位 ptr，高 32 位 len）；调用方保留由返回数据拥有的内存。
pub fn packed_bytes(data: Vec<u8>) -> u64 {
    if data.is_empty() {
        return 0;
    }
    let boxed = data.into_boxed_slice();
    let len = boxed.len() as u64;
    let ptr = Box::into_raw(boxed) as *mut u8 as u32;
    (len << 32) | ptr as u64
}

/// 安全包装宿主写入的 alloc 缓冲区；每次调用实例都会被丢弃，无需手工释放已返回缓冲区。
pub fn alloc_buffer(size: u32) -> Option<Box<[u8]>> {
    if size == 0 || size > 4 << 20 {
        return None;
    }
    Some(vec![0u8; size as usize].into_boxed_slice())
}

fn ptr_of(bytes: &[u8]) -> u32 {
    if bytes.is_empty() {
        0
    } else {
        bytes.as_ptr() as u32
    }
}

/// 写统一审计（应用侧脱敏）。
pub fn log(action: &str, result: &str, detail: &str) -> bool {
    let (a, r, d) = (action.as_bytes(), result.as_bytes(), detail.as_bytes());
    unsafe {
        host_log_write(ptr_of(a), a.len() as u32, ptr_of(r), r.len() as u32, ptr_of(d), d.len() as u32) == 0
    }
}

/// 读取插件专属 storage；未找到或未授权返回 None。
pub fn storage_get(key: &str) -> Option<String> {
    let k = key.as_bytes();
    let mut out = vec![0u8; 4096];
    let rc = unsafe { host_storage_get(ptr_of(k), k.len() as u32, out.as_mut_ptr() as u32, out.len() as u32) };
    if rc < 0 {
        return None;
    }
    out.truncate(rc as usize);
    String::from_utf8(out).ok()
}

/// 写入 ≤4096 字节 UTF-8 值。
pub fn storage_set(key: &str, value: &str) -> bool {
    let (k, v) = (key.as_bytes(), value.as_bytes());
    if k.is_empty() || k.len() > 64 || v.len() > 4096 {
        return false;
    }
    unsafe { host_storage_set(ptr_of(k), k.len() as u32, ptr_of(v), v.len() as u32) == 0 }
}

/// 读取只读渲染数据白名单字段。
pub fn render_data(name: &str) -> Option<String> {
    let n = name.as_bytes();
    let mut out = vec![0u8; 4096];
    let rc = unsafe { host_render_data_get(ptr_of(n), n.len() as u32, out.as_mut_ptr() as u32, out.len() as u32) };
    if rc <= 0 {
        return None;
    }
    out.truncate(rc as usize);
    String::from_utf8(out).ok()
}

/// 只读 UTC Unix 秒；未授权返回 0。
pub fn time_now() -> i64 {
    unsafe { host_time_now() }
}

/// 发起受控请求，返回原始宿主响应 JSON（`{"status":...,"headers":{...},"body":"..."}`）或负错误码。
pub fn http_fetch(url: &str, method: &str, headers_json: &str, body: &str) -> Result<Vec<u8>, i32> {
    let method = if method.is_empty() { "GET" } else { method };
    let headers = if headers_json.is_empty() { "{}" } else { headers_json };
    let req = format!(
        "{{\"url\":{},\"method\":{},\"headers\":{},\"body\":{}}}",
        json_quote(url),
        json_quote(method),
        headers,
        json_quote(body)
    );
    let mut out = vec![0u8; 262144];
    let rc = unsafe { host_http_fetch(ptr_of(req.as_bytes()), req.len() as u32, out.as_mut_ptr() as u32, out.len() as u32) };
    if rc < 0 {
        return Err(rc);
    }
    out.truncate(rc as usize);
    Ok(out)
}

/// JSON 字符串字面量转义（带引号）。
pub fn json_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// HTML 文本/属性转义（内核之后仍会消毒）。
pub fn html_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// 将 HTML 包装为 `{"html":"..."}` JSON 返回并打包。
pub fn emit_html(html: &str) -> u64 {
    packed_bytes(format!("{{\"html\":{}}}", json_quote(html)).into_bytes())
}

/// 释放 ABI 返回的盒装切片；宿主仅在调用方约定时调用，当前运行时每次调用结束即丢弃实例。
pub unsafe fn free_packed(value: u64) {
    let ptr = (value & 0xffff_ffff) as *mut u8;
    let len = (value >> 32) as usize;
    if !ptr.is_null() && len > 0 {
        let slice = std::ptr::slice_from_raw_parts_mut(ptr, len);
        drop(Box::from_raw(slice));
    }
}

/// 提供 SDK 标记，避免未使用导入警告影响 cdylib 构建。
pub fn sdk_version() -> &'static str {
    "1.1.0"
}

#[allow(unused)]
fn assert_sdk_layout() {
    let _ = mem::size_of::<usize>();
}
