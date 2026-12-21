// My-Blog Wasm SDK（AssemblyScript 0.28.x）— JSON over linear memory ABI v1。
// 宿主函数全部是 env 模块显式白名单导入；本库不访问 WASI、文件系统或网络，只调用宿主受控接口。

@external("env", "log_write")
declare function hostLogWrite(actionPtr: usize, actionLen: i32, resultPtr: usize, resultLen: i32, detailPtr: usize, detailLen: i32): i32;
@external("env", "storage_get")
declare function hostStorageGet(keyPtr: usize, keyLen: i32, outPtr: usize, outMax: i32): i32;
@external("env", "storage_set")
declare function hostStorageSet(keyPtr: usize, keyLen: i32, valPtr: usize, valLen: i32): i32;
@external("env", "render_data_get")
declare function hostRenderDataGet(namePtr: usize, nameLen: i32, outPtr: usize, outMax: i32): i32;
@external("env", "http_fetch")
declare function hostHTTPFetch(reqPtr: usize, reqLen: i32, outPtr: usize, outMax: i32): i32;
@external("env", "time_now")
declare function hostTimeNow(): i64;

// 每次调用宿主都会实例化全新匿名模块；保留所有分配引用直到调用结束，避免增量 GC 提前回收跨边界输入缓冲区。
let liveBuffers: ArrayBuffer[] = [];

/** 宿主分配输入缓冲区：返回线性内存数据区指针；>4 MiB 拒绝。 */
export function alloc(size: i32): usize {
  if (size < 0 || size > 4 * 1024 * 1024) return 0;
  let buf = new ArrayBuffer(size);
  liveBuffers.push(buf);
  return changetype<usize>(buf);
}

/** 返回 ptr | (len << 32) 的 ABI 打包结果。 */
export function packed(ptr: usize, len: i32): i64 {
  return (<i64>len << 32) | <i64>ptr;
}

function encoded(s: string): ArrayBuffer {
  return String.UTF8.encode(s, false);
}

function keep(buf: ArrayBuffer): usize {
  liveBuffers.push(buf);
  return changetype<usize>(buf);
}

/** 返回已编码 UTF-8 JSON 文本；out 必须本身为合法 JSON（如 {"html":"..."}）。 */
export function emitJson(json: string): i64 {
  let b = encoded(json);
  let p = keep(b);
  return packed(p, b.byteLength);
}

/** 将 HTML 片段编码为 JSON 字符串返回值（等价于 {"html":...} 的简写）。 */
export function emitHtml(html: string): i64 {
  return emitHtmlObject(html);
}

export function emitHtmlObject(html: string): i64 {
  return emitJson("{\"html\":" + jsonQuote(html) + "}");
}

/** JSON 字符串转义（含引号）；输出可安全嵌入 JSON。 */
export function jsonQuote(value: string): string {
  let out = "\"";
  for (let i = 0; i < value.length; i++) {
    let c = value.charCodeAt(i);
    if (c == 34) out += "\\\"";
    else if (c == 92) out += "\\\\";
    else if (c == 8) out += "\\b";
    else if (c == 9) out += "\\t";
    else if (c == 10) out += "\\n";
    else if (c == 12) out += "\\f";
    else if (c == 13) out += "\\r";
    else if (c < 32) out += "\\u" + hex4(c);
    else if (c == 0x2028) out += "\\u2028";
    else if (c == 0x2029) out += "\\u2029";
    else out += String.fromCharCode(c);
  }
  return out + "\"";
}

/** JSON 字符串内容转义（不含外层引号）。 */
export function jsonEscape(value: string): string {
  let q = jsonQuote(value);
  return q.substring(1, q.length - 1);
}

function hex4(v: i32): string {
  let digits = "0123456789abcdef";
  return digits.charAt((v >> 12) & 15) + digits.charAt((v >> 8) & 15) + digits.charAt((v >> 4) & 15) + digits.charAt(v & 15);
}

/** HTML 文本/属性转义，用于生成候选 HTML（内核仍会再次走消毒出口）。 */
export function htmlEscape(value: string): string {
  let out = "";
  for (let i = 0; i < value.length; i++) {
    let c = value.charCodeAt(i);
    if (c == 38) out += "&amp;";
    else if (c == 60) out += "&lt;";
    else if (c == 62) out += "&gt;";
    else if (c == 34) out += "&quot;";
    else if (c == 39) out += "&#39;";
    else out += String.fromCharCode(c);
  }
  return out;
}

// ---------- 宿主 API 包装 ----------

/** 写统一审计；失败返回 false（不抛异常，避免日志故障拖垮展示钩子）。 */
export function log(action: string, result: string, detail: string = ""): bool {
  let a = encoded(action), r = encoded(result), d = encoded(detail);
  let rc = hostLogWrite(changetype<usize>(a), a.byteLength, changetype<usize>(r), r.byteLength, changetype<usize>(d), d.byteLength);
  return rc == 0;
}

/** 读取插件专属 storage；未找到、未授权或失败返回 null（授权拒绝仍由宿主写审计）。 */
export function storageGet(key: string): string | null {
  let k = encoded(key);
  let out = new ArrayBuffer(4096);
  let op = keep(out);
  let rc = hostStorageGet(changetype<usize>(k), k.byteLength, op, 4096);
  if (rc < 0) return null;
  if (rc == 0) return "";
  return String.UTF8.decodeUnsafe(op, rc);
}

/** 写入 ≤4096 字节 UTF-8 值；失败返回 false。 */
export function storageSet(key: string, value: string): bool {
  let k = encoded(key), v = encoded(value);
  if (k.byteLength < 1 || k.byteLength > 64 || v.byteLength > 4096) return false;
  return hostStorageSet(changetype<usize>(k), k.byteLength, changetype<usize>(v), v.byteLength) == 0;
}

/** 读取宿主允许的只读渲染数据；不存在或禁止返回 null。 */
export function renderData(name: string): string | null {
  let n = encoded(name);
  let out = new ArrayBuffer(4096);
  let op = keep(out);
  let rc = hostRenderDataGet(changetype<usize>(n), n.byteLength, op, 4096);
  if (rc <= 0) return null;
  return String.UTF8.decodeUnsafe(op, rc);
}

/** 只读 UTC 时钟（Unix 秒）；未授权返回 0。 */
export function timeNow(): i64 {
  return hostTimeNow();
}

export class HttpResult {
  status: i32 = 0;
  body: string = "";
  error: string = "";
  ok: bool = false;
}

/**
 * 受控 HTTP 请求：只支持 GET/POST、HTTPS、授权主机；宿主拒绝内网解析与重定向。
 * headersJson 必须是合法 JSON 对象字符串（如 {"Referer":"https://..."}）；传空表示无额外头。
 */
export function httpFetch(url: string, method: string = "GET", headersJson: string = "{}", body: string = ""): HttpResult {
  let result = new HttpResult();
  if (headersJson.length == 0) headersJson = "{}";
  let request = "{\"url\":" + jsonQuote(url) + ",\"method\":" + jsonQuote(method) + ",\"headers\":" + headersJson + ",\"body\":" + jsonQuote(body) + "}";
  let req = encoded(request);
  let out = new ArrayBuffer(262144);
  let op = keep(out);
  let rc = hostHTTPFetch(changetype<usize>(req), req.byteLength, op, 262144);
  if (rc < 0) {
    if (rc == -2) result.error = "response_too_large";
    else if (rc == -3) result.error = "denied_or_failed";
    else result.error = "host_failure";
    return result;
  }
  let raw = String.UTF8.decodeUnsafe(op, rc);
  let parsed = parseJsonResult(raw);
  if (!parsed.ok) {
    result.error = "invalid_host_response";
    return result;
  }
  let root = parsed.value;
  let status = jsonGetInt(root, "status", 0);
  let bodyValue = jsonGetString(root, "body", "");
  result.status = status;
  result.body = bodyValue;
  result.ok = status > 0;
  return result;
}

// ---------- 轻量 JSON 解析（不依赖外部包） ----------

export enum JsonKind {
  Null,
  Bool,
  Number,
  String,
  Array,
  Object,
}

export class JsonValue {
  kind: JsonKind = JsonKind.Null;
  boolValue: bool = false;
  numberValue: f64 = 0;
  stringValue: string = "";
  items: JsonValue[] = [];
  keys: string[] = [];
  values: JsonValue[] = [];
}

export class ParsedJson {
  ok: bool = false;
  value: JsonValue = new JsonValue();
}

class JsonParser {
  private source: string;
  private pos: i32 = 0;
  private length: i32;
  failed: bool = false;

  constructor(source: string) {
    this.source = source;
    this.length = source.length;
  }

  private fail(): void { this.failed = true; }

  private skip(): void {
    while (this.pos < this.length) {
      let c = this.source.charCodeAt(this.pos);
      if (c == 32 || c == 9 || c == 10 || c == 13) this.pos++;
      else break;
    }
  }

  parse(): JsonValue {
    this.skip();
    let value = this.value();
    if (this.failed) return new JsonValue();
    this.skip();
    if (this.pos != this.length) this.fail();
    if (this.failed) return new JsonValue();
    return value;
  }

  private value(): JsonValue {
    this.skip();
    if (this.failed || this.pos >= this.length) {
      this.fail();
      return new JsonValue();
    }
    let c = this.source.charCodeAt(this.pos);
    if (c == 123) return this.object();
    if (c == 91) return this.array();
    if (c == 34) {
      let v = new JsonValue();
      v.kind = JsonKind.String;
      v.stringValue = this.string();
      return v;
    }
    if (c == 116) return this.literal("true", JsonKind.Bool, true);
    if (c == 102) return this.literal("false", JsonKind.Bool, false);
    if (c == 110) return this.literal("null", JsonKind.Null, false);
    return this.number();
  }

  private literal(word: string, kind: JsonKind, boolValue: bool): JsonValue {
    if (this.failed || this.pos + word.length > this.length || this.source.substring(this.pos, this.pos + word.length) != word) {
      this.fail();
      return new JsonValue();
    }
    this.pos += word.length;
    let v = new JsonValue();
    v.kind = kind;
    v.boolValue = boolValue;
    return v;
  }

  private number(): JsonValue {
    let start = this.pos;
    while (this.pos < this.length) {
      let c = this.source.charCodeAt(this.pos);
      if ((c >= 48 && c <= 57) || c == 45 || c == 43 || c == 46 || c == 101 || c == 69) this.pos++;
      else break;
    }
    if (this.failed || this.pos == start) {
      this.fail();
      return new JsonValue();
    }
    let text = this.source.substring(start, this.pos);
    let v = new JsonValue();
    v.kind = JsonKind.Number;
    v.numberValue = parseFloat(text);
    if (!isFinite<f64>(v.numberValue)) this.fail();
    return v;
  }

  private string(): string {
    if (this.failed || this.pos >= this.length || this.source.charCodeAt(this.pos) != 34) {
      this.fail();
      return "";
    }
    this.pos++;
    let out = "";
    while (this.pos < this.length) {
      let c = this.source.charCodeAt(this.pos++);
      if (c == 34) return out;
      if (c == 92) {
        if (this.pos >= this.length) {
          this.fail();
          return "";
        }
        let esc = this.source.charCodeAt(this.pos++);
        if (esc == 34) out += "\"";
        else if (esc == 92) out += "\\";
        else if (esc == 47) out += "/";
        else if (esc == 98) out += String.fromCharCode(8);
        else if (esc == 102) out += String.fromCharCode(12);
        else if (esc == 110) out += String.fromCharCode(10);
        else if (esc == 114) out += String.fromCharCode(13);
        else if (esc == 116) out += String.fromCharCode(9);
        else if (esc == 117) {
          let code = this.hex4();
          if (this.failed) return "";
          if (code >= 0xD800 && code <= 0xDBFF && this.pos + 6 <= this.length && this.source.charCodeAt(this.pos) == 92 && this.source.charCodeAt(this.pos + 1) == 117) {
            let save = this.pos;
            this.pos += 2;
            let low = this.hex4();
            if (this.failed) return "";
            if (low >= 0xDC00 && low <= 0xDFFF) {
              code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
            } else this.pos = save;
          }
          out += String.fromCodePoint(code);
        } else {
          this.fail();
          return "";
        }
      } else {
        if (c < 32) {
          this.fail();
          return "";
        }
        out += String.fromCharCode(c);
      }
    }
    this.fail();
    return "";
  }

  private hex4(): i32 {
    if (this.failed || this.pos + 4 > this.length) {
      this.fail();
      return 0;
    }
    let value = 0;
    for (let i = 0; i < 4; i++) {
      let c = this.source.charCodeAt(this.pos++);
      let d = 0;
      if (c >= 48 && c <= 57) d = c - 48;
      else if (c >= 65 && c <= 70) d = c - 55;
      else if (c >= 97 && c <= 102) d = c - 87;
      else {
        this.fail();
        return 0;
      }
      value = (value << 4) | d;
    }
    return value;
  }

  private array(): JsonValue {
    this.pos++;
    let v = new JsonValue();
    v.kind = JsonKind.Array;
    this.skip();
    if (this.pos < this.length && this.source.charCodeAt(this.pos) == 93) {
      this.pos++;
      return v;
    }
    while (true) {
      v.items.push(this.value());
      if (this.failed) return v;
      this.skip();
      if (this.pos >= this.length) {
        this.fail();
        return v;
      }
      let c = this.source.charCodeAt(this.pos++);
      if (c == 93) return v;
      if (c != 44) {
        this.fail();
        return v;
      }
    }
  }

  private object(): JsonValue {
    this.pos++;
    let v = new JsonValue();
    v.kind = JsonKind.Object;
    this.skip();
    if (this.pos < this.length && this.source.charCodeAt(this.pos) == 125) {
      this.pos++;
      return v;
    }
    while (true) {
      this.skip();
      if (this.failed || this.pos >= this.length || this.source.charCodeAt(this.pos) != 34) {
        this.fail();
        return v;
      }
      let key = this.string();
      if (this.failed) return v;
      this.skip();
      if (this.pos >= this.length || this.source.charCodeAt(this.pos++) != 58) {
        this.fail();
        return v;
      }
      v.keys.push(key);
      v.values.push(this.value());
      if (this.failed) return v;
      this.skip();
      if (this.pos >= this.length) {
        this.fail();
        return v;
      }
      let c = this.source.charCodeAt(this.pos++);
      if (c == 125) return v;
      if (c != 44) {
        this.fail();
        return v;
      }
    }
  }
}

/** 解析标准 JSON（对象/数组/字符串转义/数字/布尔/null）；错误通过 ParsedJson.ok 返回，不抛异常。 */
export function parseJsonResult(source: string): ParsedJson {
  let parser = new JsonParser(source);
  let value = parser.parse();
  let result = new ParsedJson();
  result.ok = !parser.failed;
  result.value = value;
  return result;
}

/** 解析标准 JSON；失败返回 JsonKind.Null，调用方需要区分时用 parseJsonResult。 */
export function parseJson(source: string): JsonValue {
  return parseJsonResult(source).value;
}

/** 取对象成员；非对象或不存在返回 null。 */
export function jsonGet(value: JsonValue | null, key: string): JsonValue | null {
  if (value == null || value.kind != JsonKind.Object) return null;
  for (let i = 0; i < value.keys.length; i++) {
    if (value.keys[i] == key) return value.values[i];
  }
  return null;
}

export function jsonGetString(value: JsonValue | null, key: string, fallback: string = ""): string {
  let child = jsonGet(value, key);
  if (child == null || child.kind != JsonKind.String) return fallback;
  return child.stringValue;
}

export function jsonGetInt(value: JsonValue | null, key: string, fallback: i32 = 0): i32 {
  let child = jsonGet(value, key);
  if (child == null || child.kind != JsonKind.Number) return fallback;
  return <i32>child.numberValue;
}

export function jsonGetBool(value: JsonValue | null, key: string, fallback: bool = false): bool {
  let child = jsonGet(value, key);
  if (child == null || child.kind != JsonKind.Bool) return fallback;
  return child.boolValue;
}

export function jsonGetArray(value: JsonValue | null, key: string): JsonValue[] {
  let child = jsonGet(value, key);
  if (child == null || child.kind != JsonKind.Array) return [];
  return child.items;
}

/** 严格解析小整数并钳制范围；非法输入返回 fallback。 */
export function parseBoundedInt(text: string, fallback: i32, min: i32, max: i32): i32 {
  if (text.length == 0 || text.length > 9) return fallback;
  let n = 0;
  for (let i = 0; i < text.length; i++) {
    let c = text.charCodeAt(i);
    if (c < 48 || c > 57) return fallback;
    n = n * 10 + (c - 48);
  }
  if (n < min) return min;
  if (n > max) return max;
  return n;
}

/** 数字转十进制 ASCII 字符串（配额配置等）。 */
export function intToString(value: i32): string {
  if (value == 0) return "0";
  let neg = value < 0;
  let n: u32 = neg ? <u32>(-value) : <u32>value;
  let out = "";
  while (n > 0) {
    let d = <i32>(n % 10);
    out = String.fromCharCode(48 + d) + out;
    n = n / 10;
  }
  return neg ? "-" + out : out;
}

/** 64 位有符号整数转十进制字符串。 */
export function int64ToString(value: i64): string {
  if (value == 0) return "0";
  let neg = value < 0;
  let n: u64 = neg ? <u64>(-value) : <u64>value;
  let out = "";
  while (n > 0) {
    let d = <i32>(n % 10);
    out = String.fromCharCode(48 + d) + out;
    n = n / 10;
  }
  return neg ? "-" + out : out;
}

/** UTF-8 编码后的字节长度（用于宿主 4096 字节限额判断）。 */
export function utf8ByteLength(value: string): i32 {
  return encoded(value).byteLength;
}

export function jsonGetI64(value: JsonValue | null, key: string, fallback: i64 = 0): i64 {
  let child = jsonGet(value, key);
  if (child == null || child.kind != JsonKind.Number) return fallback;
  return <i64>child.numberValue;
}
