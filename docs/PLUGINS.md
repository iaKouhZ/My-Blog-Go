# 插件开发文档（Go 版）

Go 版不执行 PHP 插件。扩展按可信度分三级，共用 `internal/hook` 事件总线；安全敏感能力（验证码渠道、认证介入、角色变更、任意 SQL、文件写、后台页面注入）只属于编译进二进制的 L1。L2/L3 在后台「插件」页启用；默认 `active_plugins=[]`，`smtp-mailer` 与 `aliyun-sms` 预装但默认禁用。

## 1. 钩子总线与失败策略

- `internal/hook.Bus`：回调 `func(ctx context.Context, args ...any) (any, error)`；按优先级升序、同优先级稳定插入；每次分发取快照，回调内增删不影响本次；归属通过不可变 context 传递，嵌套/异常/panic 后恢复。
- `Do(event, args...)` 执行动作，收集错误；`DoOwned(owner, event, args...)` 仅触发指定归属回调（如 `/bangumi` 兼容路由只取 `bangumi-wall` 归属输出；该插件不再随附，路由保留给自行上传的已签名包）；`Apply(event, value, args...)` 链式过滤，回调第一参数是当前值。
- **拦截型 FailClose**：`comment_write_allowed`、`comment_before_save`、`comment_pre_save`、`post_pre_save`（应用的 Lua/Wasm 适配器亦把 `post_saved` 通知归为 FailClose 以暴露失败）。回调报错、panic、超时或返回非布尔结果立即中止，写入被拒绝并写 `hook.failed:<event>` 审计；验证码/评论/文章调用方按 fail-close 处理。系统级评论关闭由内核服务端独立强制（全站 `options.comments_closed` 与单篇 `options.comment_closed_posts`）：`comment_area_state` 经插件过滤后内核固定把 `form/actions` 置 false（已有评论列表保留），`comment_write_allowed` 在内核关闭状态下先于插件过滤拒绝 `create/update/delete`，L2/L3 钩子不能重新打开已关闭评论。
- **展示型 FailOpen**：`front_head`、`front_footer`、`front_sidebar`、`sidebar_widgets`、`front_posts`、`post_content`、`comment_area_state` 等；失败跳过该回调并记录/审计，不影响整页。总线默认分发超时 500ms，仅当调用方 context 未设置 deadline 时生效；调用方已设置 deadline 时完全尊重该期限。Lua 每次单钩子调用另有 50ms（上限 200ms）与指令预算；Wasm 非网络插件默认 50ms（上限 200ms），声明并获授权 `http_fetch` 的插件使用有界网络预算 6s（上限 10s）；内核为 `front_head`/`front_footer`/`front_sidebar`/`post_content`/`comment_area_state` 等展示钩子在存在已授权网络 Wasm 插件时注入匹配预算的父 deadline，`/bangumi` 与首页侧栏两条路径一致。对内核动作 `front_head`/`front_footer`，即使没有任何插件回调，内核也会追加启用插件自有 `assets/` 的 `<link rel="stylesheet">` 与 `<script src="…" defer>`（见 §4.4）。
- 已触发事件（按执行点）：`init` 之后启动扩展；`front_head/front_footer/front_sidebar/sidebar_widgets` 模板；`post_card_before/after`、`author_header_after`、`single_content_after`、`comments_before/after`、`page_content_after`、`auth_form_footer(page)`、`profile_cards(user)`、`post_edit_fields(post)`、`post_list_row_actions(post)`、`comment_list` 行内扩展预留；`post_content(html)`（正文渲染后，仅 L1 内核可信回调）；`front_posts(posts, context)`；`password_blacklist(list)`；`comment_area_state(state, post)`、`comment_write_allowed(allowed, action, post_id, comment_id)`、`comment_before_save(data)`、`comment_pre_save(data)`、`post_pre_save(data, id, is_new)`；`post_saved(id, data, is_new)`、`post_deleted(id)`；`user_register(id, data)`、`password_reset(id)`。
- 模板动作钩子输出以 `template.HTML` 渲染；扩展返回的展示片段必须先经内核消毒。L2/L3 的输出适配器会调用 `render.NewSanitizer`（绑定当前请求外链图片策略）；`post_content` 的候选 HTML 同样再走白名单出口。

## 2. L1 内置模块

源码接口为内核私有注册表（`internal/app/modules.go`）；不对外提供 Go 插件加载。随包模块：

| slug | 能力 | 默认配置键（`options` 中 `plugin_<slug>_<key>`） |
|---|---|---|
| `smtp-mailer` | 经 `verify.Provider` 声明 `email`；SMTP AUTH LOGIN/PLAIN、none/ssl/starttls | `host,port(465),encryption(ssl),username,password,from_name,max_attempts(2,内核钳制1–5)`；`langs/*.json` 随包，外发邮件按 `admin_locale` |
| `aliyun-sms` | 声明 `sms`；标准库 HMAC-SHA1 RPC `SendSmsVerifyCode`，端点 `https://dypnsapi.aliyuncs.com/` | `access_key_id,access_key_secret,sign_name,template_code(100001),scheme_name,valid_time(10,1–60),interval(60,0–3600),max_attempts(2)`；密钥留空不修改，日志/错误脱敏 |
| `qq-login` | QQ OAuth2（graph.qq.com 固定 HTTPS + TLS 校验）、state HMAC/一次性/绑定身份指纹/10 分钟 TTL、绑定锁 | `appid,appkey,domain,secret(自动生成)`；`/qqlogin/start` GET 仅发起，`/qqlogin-callback` 只校签换身份，`/qqlogin/complete` POST+CSRF 实际登录/绑定；`/qqlogin/bind`、`/qqlogin/unbind` POST+CSRF+当前密码重验 |

> 系统级评论关闭不属于插件：`comment-guard` L1 模块与 `plugins/comment-close` 示例均已移除，功能由内核读取 `options.comments_closed`（默认 `0`）与 `options.comment_closed_posts`（JSON 数字数组）独立强制；`comment_area_state`、`comment_write_allowed`、`comment_before_save`、`comment_pre_save` 仍作为扩展点保留。

启用模块需后台 `manage_plugins`、CSRF、当前密码重验、外链图片主机声明确认（即使为空也确认），并写 `plugin.activate`、`plugin.media_approval` 与 `plugin.deactivate` 审计。内置模块设置页（SMTP 保存与测试发送、Aliyun、QQ）的 POST 同样要求 `manage_plugins`、CSRF 与当前密码重验，表单带 `data-confirm-password`；重验失败写 `password_confirmation_failed` 审计并拒绝。L1/L2/L3 插件卡片的启用与重新授权表单由服务端默认预填当前清单静态声明的可信域名与能力（L2 取 `external-media.json` 的 `img_hosts`，L3 取 `capabilities.http_fetch`/`ext_media` 与 `storage`/`clock`），确认标记 `img_confirm=1` 以隐藏域提交，管理员无需手抄主机或额外勾选确认框即可点击“一键授权并启用”或用“一键授权”重新确认；仍可手工改为声明子集。SMTP/aliyun 设置页由 L1 内核生成，第三方 L2/L3 不能注册后台页面。

## 3. L2：Lua 轻量钩子

### 3.1 包格式

`MYBLOG_PLUGIN_DIR/<slug>/`：

```json
{
  "slug": "hello-world",
  "name": "Hello World (Lua)",
  "version": "1.0.0",
  "description": "L2 沙箱示例：在页脚输出经 HTML 转义的问候语",
  "hooks": ["front_footer"],
  "default_options": {"greeting": "来自 Lua 沙箱的问候"}
}
```

- `plugin.json` 严格解码，未知字段拒绝；`slug ^[a-z0-9-]{1,64}$`、`version` 语义化版本必填、`hooks` 1–16 个不重复、`capabilities` 必须缺省或空数组、`default_options` ≤32 条（键 `^[a-z0-9_]{1,64}$`、值合法 UTF-8 ≤4 KiB）；`main.lua` 固定文件名且为普通文件、≤256 KiB；`plugin.json` 的 `slug` 必须与所在目录名一致（Lua/Wasm 加载前均强制绑定，不一致拒绝加载并写 `plugin.slug_mismatch` 审计）。
- 入口仅 `blog.on` 白名单钩子（每个 hook 1 个 Lua 闭包、每插件独立 `lua.LState`）：`comment_area_state, comment_before_save, comment_pre_save, comment_write_allowed, front_footer, front_head, post_content, post_deleted, post_pre_save, post_saved`。未列入的敏感钩子即使声明也拒绝加载。
- 上传 zip 的条目扩展白名单为 `.json/.lua/.wasm/.md/.sig`、插件自有静态资源 `.css/.js` 与 `.png/.jpg/.jpeg/.gif/.webp/.svg/.woff/.woff2/.ttf/.otf/.eot`（仍不接受服务端可执行的 `.html/.htm/.xhtml/.php/.phtml/.jsp/.asp/.cgi/.sh/.exe` 等类型），仍防穿越/隐藏文件/符号链接/压缩炸弹；须含 `plugin.json` 且校验 main 文件与 hooks。静态路由只服务 `/plugins/<slug>/assets/`（只读普通文件，拒绝隐藏段、`..`、反斜杠、目录列举）。上传/启用需管理员当前密码重验。清单的 `default_options`（键 `^[a-z0-9_]{1,64}$`、值合法 UTF-8 ≤4 KiB）在首次启用时由内核仅对缺失的 `plugin_data` 键补写缺省值，不覆盖已有配置；活动插件若声明 `default_options`，插件列表展示「插件设置」，由内核生成固定键表单（不执行插件注入的后台 HTML），保存需重验当前密码、写 `plugin.<slug>.config` 审计并重建运行时；重载失败会撤销 `active_plugins` 中的启用状态，防止拦截型钩子静默缺席旁路。

### 3.2 沙箱与限制

- 只打开 base/string/table/math；`os/io/debug/package` 不加载，`require/dofile/loadfile/print/newproxy` 等置空；`string.rep/format` 有界，调用栈上限 128，数据栈有界。
- 默认每次调用 50ms、上限 200ms，指令预算默认 1,000,000、上限 10,000,000；超时/超指令/死循环经总线按策略处理。**无硬内存隔离**：拼接、gsub、table.sort 等仍有堆放大残余风险，L2 只适合管理员主动安装的可信脚本；限制启用数量并监控进程内存。升级 gopher-lua 前必须重跑 `internal/lua` 死循环/超时/指令预算测试。
- 输入/输出值深拷贝；输入支持 nil/bool/string/整数/有限浮点/数组/字符串键表，节点≤4096、深度≤16、字符串累计≤1 MiB；返回值只允许 nil/bool/string/table，数字/函数/userdata/混合键/稀疏数组拒绝。对外错误为净化短消息，不含路径、traceback、Go 堆栈或宿主敏感原文。

### 3.3 宿主 API（唯一白名单）

| API | 语义/上限 |
|---|---|
| `blog.on(hook, fn)` | 必须在清单声明且属白名单；每钩子仅 1 个 Lua 闭包 |
| `blog.log(action, result, detail?)` | 写统一审计 `category=plugin`，应用负责脱敏；各字段 ≤64/64/1024 字节、合法 UTF-8 |
| `blog.option_get(key)` / `blog.option_set(key, value)` | 只访问 `plugin_data(plugin=<当前 slug>,scope='global',user_id=0)`；key≤64、value≤4096 字节。内核/Lua 运行时固定注入 slug，脚本不能指定其它命名空间 |
| `blog.t(key, ...)` | 查插件目录 `langs/<admin_locale>.json` → `langs/zh_CN.json`；最多 8 参数，返回 ≤4096 字节 |
| `blog.util.html_escape(s)` | `html.EscapeString`，输入≤64 KiB |
| `blog.util.slug_valid(s)` | `^[a-z0-9-]{1,64}$` |
| `blog.util.time_format(ts[, layout])` | Unix 秒按站点 `time.Local` 格式化，默认 `2006-01-02 15:04:05` |

不提供网络、文件、SQL、会话/用户口令访问。

### 3.4 返回值约定（应用适配器）

- `front_head/front_footer`：插件返回的 HTML 字符串或 `{html="..."}` 片段经当前请求消毒器白名单后插入；除此之外，内核会自动追加所有已启用插件自有 `assets/` 中的 `.css`（`front_head`，`<link rel="stylesheet" href="…">`）与 `.js`（`front_footer`，`<script src="…" defer></script>`）标签，模板只需保留 `{{doAction "front_head"}}`/`{{doAction "front_footer"}}`，主题无需也无法声明插件 CSS/JS，模板上下文不新增键。
- `post_content`：入参表 `{content=...}`；返回完整 HTML 字符串或 `{html="..."}`，随后仍走统一消毒出口。
- `comment_area_state`：入参 `{list,form,actions,post_id}`；返回表可覆盖三个布尔字段；内核系统级评论关闭会在过滤后将 `form/actions` 强制为 false（插件不能重开）。
- `comment_write_allowed`：入参 `{allowed,action,post_id,comment_id}`；返回 bool 或 `{allow=bool}`，最终与原值 AND；内核关闭状态先于插件拦截，`create/update/delete` 固定拒绝。
- `comment_before_save/comment_pre_save`：入参 `{post_id,user_id,parent_id,content}`；返回 nil/true 放行、false 或 `{allow=false}` 拒绝（FailClose）、或表内 `content` 改写。`comment_pre_save` 在 `comment_before_save` 之后执行。
- `post_pre_save`：入参含 `id,is_new,title,excerpt,cover,status,content`；nil/true 放行、false/`{allow=false}` 拒绝、表内字符串字段改写。改写结果写库前由内核再次校验：`title` 非空且 ≤255 字符、`content` ≤200000 字符、`excerpt` ≤500 字符、`cover` 为空或合法 `uploads/` 图片路径、`status` 为 `draft/pending/published`、`slug` 为空或合法 slug、`is_page` 为 0/1；不合规拒绝写入并写失败审计（`reason=filter_invalid`）。
- `post_saved/post_deleted`：仅通知，入参 `{id,...}`；失败写审计不回滚核心事务。

示例源码：[hello-world](../plugins/hello-world/main.lua)（原 `comment-close` 示例已随系统级评论关闭移除，拦截型钩子行为改由测试内联 Lua 夹具覆盖）。

## 4. L3：Wasm 沙箱插件

### 4.1 清单、授权与资源限额

目录 `<slug>/plugin.json`、`plugin.wasm`（或 `main.wasm`）：

```json
{
  "slug": "sidebar-feed",
  "name": "Sidebar Feed",
  "version": "1.0.0",
  "hooks": ["front_sidebar"],
  "capabilities": {
    "storage": true,
    "clock": true,
    "http_fetch": ["api.example.com"],
    "ext_media": ["cdn.example.com"]
  },
  "default_options": {"limit": "12", "cache_ttl": "1800", "title": "资料栏"}
}
```

- 清单摘要是原始 `plugin.json` 字节的 SHA-256；清单 `slug` 必须与所在目录名一致，加载/启用前强制绑定（不一致拒绝并写审计）。未批准时后台服务端上下文默认预填清单静态声明的全部 `http_fetch`/`ext_media` 主机并默认勾选声明的 `storage`/`clock`；默认值仅来自当前清单并经既有 `NormalizeGrant`/`ValidateGrant` 校验，不返回未声明项，管理员可保留默认值或手工改为声明子集后点击“一键授权并启用”完成授权与启用（确认标记 `img_confirm=1` 为隐藏域，无需逐个勾选）。已启用但外链图片未授权、或 Wasm 授权缺失/未包含声明的 `ext_media` 的插件卡片提供“一键授权”按钮，提交预填的声明域名/能力与确认标记即可重新确认；重新授权后内核会重建 Wasm 运行时使新能力子集立即生效，加载失败同样回滚启用状态并写审计。授权记录存 `options.wasm_grants_<slug>`（含摘要与子集）并写入申请令牌 HMAC（会话密钥+摘要+声明主机）；提交令牌、清单摘要与声明主机仍严格校验，只接受声明子集。清单变化摘要失配即回到零能力，重新启用确认后才生效。
- `capabilities.storage` 只允许读写该插件自己的 `plugin_data` 全局键（key `[a-z0-9_]{1,64}`，值≤4096 字节）。`capabilities.clock` 为可选只读 UTC 时钟：不授权时 `time_now()` 返回 0 并记拒绝审计；授权只返回 Unix 秒，不提供 WASI、随机源、文件或网络。`http_fetch` 只接受声明主机的授权子集，强制 HTTPS；`ext_media` 授权子集在插件启用时并入全站 `imgHosts`/CSP `img-src`，仍由内核统一消毒出口输出图片。授权记录 `Grant{Storage,Clock,HTTPFetch,ExtMedia}` 与申请令牌 HMAC 同步绑定 `clock` 声明。
- 允许钩子：`front_head/front_footer/front_sidebar/post_content/comment_area_state/comment_write_allowed/comment_before_save/comment_pre_save/post_pre_save/post_saved/post_deleted`；拒绝后台页面注入、路由认证介入等。
- `wazero` 运行配置：默认内存上限 **256 页 = 16 MiB**（可在创建时指定至 2048 页上限），`WithCloseOnContextDone(true)`，每次调用独立匿名实例、stdout/stderr 丢弃、不实例化任何 WASI（导入 WASI 的模块实例化失败）、不挂载文件/环境/socket/WASI 时钟/随机源；wazero 自身不自动调用 start 段。为支持真实语言 SDK，若模块导出 reactor 初始化函数 `_initialize`，宿主在 `alloc` 前于同一次调用超时内执行它（AssemblyScript `--exportStart _initialize`、TinyGo `c-shared`）；不调用命令入口 `_start`，不调用任意其它启动函数。`time_now()` 仅在管理员授权 `clock` 后提供只读 UTC 秒。调用预算分层：非网络插件默认单次 50ms、上限 200ms；声明并获授权的 `http_fetch` 插件改用 `Options.NetworkTimeout`（默认 6s、硬上限 10s），其中单次 `http_fetch`（DNS/拨号/TLS/响应）总预算 5s、响应≤256 KiB；渲染扩展默认 200ms；并发信号量默认 4、上限 32；输入≤4 MiB、输出≤1 MiB、wasm 二进制≤8 MiB；网络权限仍限于已授权主机、HTTPS、公网固定 IP 与禁止重定向。活跃动态扩展上限 16。
- 启用/上传同 L1：CSRF、当前密码重验、审计；启用运行失败自动回滚 `active_plugins`。禁用/卸载撤销总线归属并关闭运行时；非内置插件在启用或禁用状态均可直接卸载（卸载仍重验当前密码与 CSRF，启用中的插件会先移出 `active_plugins`、停止运行时），卸载清理 `plugin_<slug>_*` 选项、`plugin_data` 行以及派生键 `wasm_grants_<slug>`、`img_approval_plugin_<slug/长 slug 哈希>`、`img_hosts_plugin_<slug/哈希>`；孤儿扫描同时识别 `wasm_grants_%` 派生键（哈希图片键在无法反推 slug 时仅能随已知 slug 的卸载路径清理）；L1 内置模块编译进二进制，不能卸载，只能禁用。

### 4.2 二进制 ABI（JSON over linear memory，v1）

模块必须：

1. 导出 `memory`、`alloc(i32 size) -> i32 ptr`（返回客户内存内可写缓冲区起始地址；0 无效）；
2. 为每个清单钩子导出 `hook_<hookName>(i32 input_ptr, i32 input_len) -> i64`，返回 `ptr | (len << 32)`（低 32 位指针、高 32 位长度）；`len=0` 表示 nil；可选导出 reactor 初始化 `_initialize() -> ()`（如语言运行时需要，见 §4.1）；
3. `theme-renderer` 导出 `render(i32 input_ptr, i32 input_len) -> i64`，不导出/不调用普通 `hook_*`。

宿主把输入 JSON UTF-8 写入 `alloc` 返回区，调用导出后从返回指针读取 UTF-8 JSON；钩子输出须为合法 JSON（bool/string/object 等，按第 3.4 节语义）；`render` 输出可为 JSON 字符串、`{"html":"..."}` 或原始 HTML 候选。运行库位于 `internal/wasm`，每次调用失败/超时/越界/错误 ABI 都返回错误并由事件总线决定 fail-close/fail-open。Wasms 返回值从不直接写出：渲染候选与展示钩子片段均进内核消毒器。

### 4.3 宿主函数（导入模块 `env`）

所有函数接收 i32 偏移/长度，越界或非法 UTF-8 返回失败码；`0` 成功，`-1` not found，`-2` 输出缓冲太小（返回所需长度语义见实现），`-3` 能力未授权/拒绝，`-4` 宿主失败。错误详情不泄露给脚本，只经脱敏审计；`http_fetch` 拒绝审计写固定分类 `http_fetch:<reason>`（不包含响应正文、URL 查询、密钥或底层 Go 错误文本）。

| 名称 | 参数 → 返回 | 说明 |
|---|---|---|
| `log_write` | `(action_ptr,len,result_ptr,len,detail_ptr,len) -> i32` | 审计 `category=plugin`、动作自动补 `<slug>.` 前缀、应用统一脱敏；长度上限 64/64/1024 |
| `storage_get` | `(key_ptr,len,out_ptr,out_max) -> i32` | 需 `storage` 授权；found 返回写入字节数，未找到 -1；键≤64 |
| `storage_set` | `(key_ptr,len,val_ptr,len) -> i32` | 需 `storage` 授权；值≤4096 字节 |
| `render_data_get` | `(name_ptr,len,out_ptr,out_max) -> i32` | 只读白名单：`site_name/language/locale/path/post_id/user_id`，其它返回 -1；每值≤4096 |
| `http_fetch` | `(req_ptr,req_len,resp_ptr,resp_max) -> i32` | 需 `http_fetch` 授权；请求 JSON 仅 `url,method(GET/POST),headers,body`，未知字段拒绝；响应写 JSON `{status,headers,body}`；单次请求总预算 5s、响应上限 256 KiB；失败写固定分类审计 |
| `time_now` | `() -> i64` | 需 `clock` 授权；只读 UTC Unix 秒；未授权返回 0 并写 `wasm.capability_denied` 审计。不提供时区/时间格式/随机数 |
| `abort` | `(msg_ptr,file_ptr,line,column) -> ()` | AssemblyScript 等语言运行时报错支持；不返回宿主细节，记录 `guest_abort` 失败审计后 guest 以 trap 终止本次调用 |

`http_fetch` 安全细则：主机必须在管理员授权集合（精确或 `*.example.com`，裸域不含在通配内）；拒绝带 userinfo、非 443 端口、fragment、反斜杠/空白/控制字符、非 HTTPS。DNS 经单点解析，**任一** A/AAAA 落入内网、环回、链路本地、未指定、组播、文档/保留、CGNAT、NAT64/IPv4 映射私网等即拒绝；全部解析结果校验为公网后，拨号顺序优先 IPv4 再 IPv6（避免无 IPv6 路由容器被首条 AAAA 拖垮），仍只连接已解析固定 IP 并证书校验域名，不再次解析（防 DNS rebinding）。不接受环境代理，不跟随重定向（3xx 原样返回）；请求体≤1 MiB、头≤32；单次请求（DNS/拨号/TLS/响应）预算 5s，响应读取超过上限即失败。失败审计 `wasm.capability_denied` detail 固定脱敏为 `http_fetch:<reason>`：未授权为 `not_authorized`，其余分类 `invalid_request`、`dns_failed`、`non_public_ip`、`dial_failed`、`tls_failed`、`timeout`、`response_too_large`、`fetch_failed`。测试在 `internal/wasm/runtime_test.go`，覆盖内网 IP 表、私网 DNS 拒绝、非授权/非 HTTPS/端口/重定向不跟随约束、双栈 IPv4 优先、固定失败分类、授权插件慢于 50ms 的模拟请求与网络超时、未授权/非网络短预算及总线父 deadline 行为。

### 4.4 扩展包签名与“仅签名包”模式（二期）

- 默认设置：`options.require_signed_packages` 缺省/新库/旧库补缺均为 `"1"`。强制范围是 **L3 Wasm 插件**与**含 `renderer.wasm` 的前台主题渲染扩展**；此外，启用插件自有 CSS/JS 自动注入前同样按此开关校验包签名（仅在该插件确有 `.css`/`.js` 资源时触发，见下文“插件自有 CSS/JS 自动加载”），因此 L2/L3 插件无法借主题注入未签名的 JS/CSS。L2 Lua 与普通模板主题不带 Wasm 且不携带插件自有资产注入场景时不强制。管理员在后台「安全设置」显式关闭后，未签名 L3/渲染主题与未签名插件资源可安装/加载/注入，但**只要包内带 `package.sig`** 仍必须通过完整验签，未知密钥/坏签名/摘要不符不被当成“未签名”放行。
- 验签点：插件上传解压后、插件启用（重验密码之后、写授权之前）、启动/重新加载运行时、启用插件自有 CSS/JS 自动注入前（发现资源时）、主题上传（含 `renderer.wasm`）、主题启用、每次正文渲染解析 Wasm 渲染器前；运行期篡改/摘要失配不会沿用已批准的旧摘要。失败写 `plugin.*`/`template.*` 审计（reason `signature_<cause>`），HTTP 只展示通用拒绝原因，不含密钥材料或堆栈。
- 包根目录 `package.sig` 是 ≤4 KiB 的严格 JSON（未知字段/多余尾随数据拒绝）：

```json
{"alg":"ed25519","key_id":"<64位hex = SHA-256(原始32字节公钥)>","digest":"<64位hex>","signature":"<Ed25519签名的base64>"}
```

- 规范摘要 `digest`：按相对路径 UTF-8 字典序枚举包根下**除顶层 `package.sig` 外的全部普通文件**（包含 `plugin.json`、Wasm、模板、CSS/JS、语言包、README 与资源；拒绝符号链接/特殊文件/反斜杠/控制字符/`..`/超 64 MiB 单文件），计算 `SHA-256("myblog-package-v1\n" || 对每个文件: relpath || NUL || hex(SHA-256(file)) || "\n")`。签名消息是 `"myblog-package-v1\0" || kind || "\0" || slug || "\0" || digest`，`kind` 仅 `plugin|theme`，`slug` 为小写目录名。因此改任一文件、换 slug、把插件签名拿去当主题或反之都会失败；`.sig` 自身不参与摘要。
- 受信公钥：内核 `internal/signature/trusted/*.pem` 编译内置官方发布公钥——`release-2026-ed25519.pub.pem`（key_id `899f5e64e440a6adbfe62b36b4f2afb0308e38d548a53b5df2c2710efb936124`，用于三个 hello-world 插件）与 `release-2027-ed25519.pub.pem`（key_id `710c3b1220e0e11687814fa82437871addaf12bd4d8abc981c3f1aceccb165a9`，用于重签后的 `wasm-demo` 主题）；部署方可通过 `MYBLOG_TRUSTED_KEY_DIR` 追加自己的普通文件 `*.pub`/`*.pem`（PKIX PEM 或 32 字节 hex/base64/raw）。目录/文件配置错误或没有任何公钥启动失败；后台安全页只读显示所有 key_id。**私钥不进入代码、二进制、数据表、日志或发布 zip**；2027 发布密钥对在仓库外临时目录生成并仅复制公钥入库，完成 `wasm-demo` 重签与离线验签后已销毁私钥。
- 离线工具（仅维护者，非运行时 HTTP）：`go run ./tools/signpack keygen -out-dir <仓库外目录> -prefix <名称>` 生成 PKCS8 私钥 PEM 与公钥 PEM（私钥权限 0600、拒绝覆盖）；`signpack sign -kind plugin|theme -slug <slug> -dir <目录> -key <私钥文件>` 原子写 `package.sig`；`signpack verify ... [-key-dir <额外公钥目录>]` 用内置+额外公钥验签。工具只依赖标准库 Ed25519，不新增 Go 模块依赖。私钥泄露时立刻用新 keygen 公钥部署并重建/轮换，旧 key 从受信集合移除。
- 随附已签名包：`plugins/hello-world-wasm`、`plugins/hello-world-tinygo`、`plugins/hello-world-rust`（仍由 `release-2026` 密钥签名，字节未改动），以及 `web/themes/wasm-demo`（主题，含 `renderer.wasm`；已移除主题内残留的 `assets/bangumi-wall.css` 与 header 引用，并由 `release-2027` 新公钥重签）；`release/packages/*.zip` 为对应的 `hello-world-wasm.zip`、`hello-world-tinygo.zip`、`hello-world-rust.zip`、`wasm-demo.zip` 可上传包。`bangumi-wall` 不再随仓库、发布包或 SDK 构建产物附带；管理员自行签名上传时内核保留的 `/bangumi` 兼容路由与 `plugin_page` 视图仍可使用，其 CSS/JS 应放在插件自身 `assets/` 而非主题。签名覆盖包内运行文件，发布后编辑 README/CSS 必须重签，否则包被拒。仓库 `.gitattributes` 对三个已签名 hello-world 插件目录与 `web/themes/wasm-demo` 标记 `-text`，防止跨平台换行转换破坏已签名字节；重签须在 LF 副本上进行并与提交 blob 一致。
- 插件自有 CSS/JS 自动加载：对 `active_plugins` 中合法、非内置且目录存在的插件，内核递归扫描 `<PluginDir>/<slug>/assets/`，只接受普通 `.css`/`.js` 文件（跳过隐藏文件/目录、符号链接、特殊文件、非 CSS/JS 扩展与含穿越语义或非常规字符的路径；每插件最多 64 个、全部启用插件合计最多 256 个、相对路径 ≤200 字节、目录深度 ≤8），按 slug 与相对路径字典序稳定输出，生成同源 URL `<basePath>/plugins/<slug>/assets/<escaping>?v=<modtime>`，每请求缓存一次（`reqState.cache`）。`front_head` 输出 `<link rel="stylesheet" href="…">`，`front_footer` 输出 `<script src="…" defer></script>`，与插件钩子输出并存且每个动作只注入一次；标签由内核做 HTML 转义，不引入内联脚本、不修改主题模板上下文、不放松前台 CSP（`style-src 'self'; script-src 'self'`）。**签名门禁**：仅当该插件确有 `.css`/`.js` 待注入时才执行 `inspectPackageSignature("plugin", slug, dir, require_signed_packages)` 与 `acceptPackageSignature`——默认 `require_signed_packages=1` 要求有效签名（未签名/篡改/未知密钥一律跳过）；显式关闭为 `0` 时未签名包可注入，但携带无效 `package.sig` 仍跳过。因此 L2/L3 不可信 JS 不能绕过默认签名门禁；主题（含 `wasm-demo`）不再承载插件 CSS/JS。静态路由 `/plugins/<slug>/assets/` 本身仅做只读路径安全校验，不按启用/签名状态拦截（L-14 已接受残余风险，见 [SECURITY-COMPLIANCE.md](SECURITY-COMPLIANCE.md) §6）。测试见 `internal/app/plugin_assets_test.go`（注入排序/嵌套路径/忽略项/空回调注入/签名门禁正反/静态路由边界/上传 `.js` 白名单/随附四包验签与主题无 `bangumi-wall.css`）。

### 4.5 theme-renderer

- 主题 `theme.json` 声明 `"renderer": "<name>"` 且目录含 `renderer.wasm` 时，启用主题会把二进制 SHA-256 写入 `options.theme_renderer_approval_<theme>`；渲染时**同时**核对二进制摘要与 §4.4 包签名（强制开启时两者都必须满足）。摘要不一致/签名缺失、不受信或包内其它文件被篡改，都不注册命名渲染器并写 `renderer.unconfirmed` 审计，自动回退 goldmark；文件替换后必须重新走启用/授权确认并重新签名。UI 会提示“该主题自带渲染器，将接管正文解析”。渲染扩展无网络/存储写权限，存储读取也默认未授予。
- 每次调用独立 wazero 实例、默认 200ms/16 MiB；`render_data_get`/输入上下文仅白名单只读字段（文章 ID、语言、站点名、路径等），不暴露会话或其它用户数据。
- 扩展异常、超时、越界或输出超限：`render.Registry.RenderSafe` 回退默认渲染器并调用 `OnFallback` 写 `renderer.fallback` 审计；**任何成功返回仍经过 bluemonday 白名单 + 请求绑定的外链图片回调 + 内核生成的 CSP**，不存在“已消毒直出”通道。
- 完整示例 `web/themes/wasm-demo`：由默认主题派生的可启用前台主题，`theme.json` 声明 `renderer: demo-as-renderer`，`renderer.wasm` 由 `sdk/assemblyscript/examples/theme-renderer.ts` 编译。示例实现有意精简的 Markdown 子集（ATX 标题、段落/换行、粗体、行内代码、围栏代码、无序/有序列表、简单引用、HTML 转义），输出带 `wasm-renderer-output` 包裹标记并交给统一消毒；它不是完整 Markdown 实现，生产需要完整语法请使用 goldmark 或成熟解析器。`renderer.wasm` 零宿主导入（除 AssemblyScript `abort` 运行时报告外无能力调用），包已用 2027 新发布公钥重签；主题不再携带 `assets/bangumi-wall.css`（插件 CSS 归插件 `assets/`）；仓库真实 MySQL HTTP 集成测试验证启用后渲染成功、篡改主题文件后验签失败并回退 goldmark/写审计。

### 4.6 SDK、完整示例与构建

- `plugin_page` 兼容路由与可选插件包：内核保留 `GET/HEAD /bangumi` 兼容整页路由（目标归属 slug 为 `bangumi-wall`）与默认主题 `plugin_page` 视图，供管理员自行上传已签名 `bangumi-wall` 包后使用；仓库/发布包/SDK 构建产物不再附带该插件及其 CSS，默认主题不再预载其样式。已启用且目录存在时，内核只按归属触发 `front_sidebar` 展示钩子并渲染前台 `plugin_page` 视图（`pluginHtml/pluginTitle/pluginSlug`，输出仍经统一消毒、外链图片策略与 `img-src` CSP），未启用/不存在返回 404，非 GET/HEAD 返回 405；已启用但钩子失败或空输出时 fail-open 渲染“暂不可用”提示。默认主题 `sidebar.html` 在 `pluginSlug` 存在时抑制通用 `front_sidebar`，因此 `/bangumi` 每次请求只触发一次归属钩子的网络期限分发，首页侧栏仍走通用路径；已签名 `web/themes/wasm-demo` 经 M26 重签后仍保持不携带 `plugin_page.html` 并回退默认主题的 `plugin_page`，且已删除主题内残留的 `bangumi-wall.css` 与 header 引用（插件自有 CSS/JS 由内核从启用插件 `assets/` 注入 `front_head`/`front_footer`）。自动化用临时 `bangumi-wall` 夹具验证路由归属过滤、单次分发、输出消毒、默认主题模板渲染、CSP、`wasm-demo`/自定义主题回退与 fail-open（`internal/app/plugin_page_test.go`），`internal/wasm/runtime_test.go` 以本地 TLS mock 验证 `http_fetch` 授权慢请求、未授权门槛、网络超时、固定失败分类与 IPv4 优先；真实公网 B 站可用性/风控属于外部运行条件，不经测试绕过。
- AssemblyScript SDK（`sdk/assemblyscript/myblog.ts`，锁定 `assemblyscript 0.28.21`，Node 仅构建期）：宿主函数包装、`alloc`/`packed`、JSON 字符串与 HTML 转义、受控 `httpFetch`、零依赖 JSON 解析器（不抛异常，`parseJsonResult.ok`）、整数限额与数值工具。两个示例源码 `examples/hello-world.ts`、`examples/theme-renderer.ts` 由 `npm ci && npm run build`（或 `npm run build:hello|build:renderer`）编译至 `sdk/assemblyscript/build/` 并复制到 `plugins/hello-world-wasm/plugin.wasm` 与 `web/themes/wasm-demo/renderer.wasm`；编译参数 `--runtime stub --exportStart _initialize --optimize --noAssert --maximumMemory 256`（hello 8 页、renderer 16 页初始）。选择 `stub` 是因为宿主每次调用均创建全新匿名实例并丢弃，无需 GC，单调分配降低冷启动与体积（产物 hello-world 10,011 / theme-renderer 15,134 bytes）。不再有 bangumi-wall 构建目标；构建脚本不接触私钥，重编后需维护者重签才符合默认门禁。
- TinyGo SDK（`sdk/tinygo/myblog.go` + `examples/hello-world/main.go`）：`//go:wasmimport env` 宿主包装与 `//go:wasmexport alloc/hook_front_footer`、`_initialize` reactor；目标 `wasm-unknown -buildmode=c-shared -scheduler=none`，不导入 WASI。Windows v0.45.0 工具链注意事项与构建命令见 `sdk/tinygo/README.md`、`sdk/tinygo/build.ps1`；产物已随仓库并由 wazero 测试实际调用。
- Rust SDK（`sdk/rust/myblog` + `examples/hello-world`，Cargo workspace/`Cargo.lock`）：无外部 crate、`crate-type=cdylib`、`wasm32-unknown-unknown`，`#[link(wasm_import_module="env")]` 包装白名单宿主、`#[no_mangle] alloc/hook_front_footer`；`cargo build --locked --manifest-path sdk/rust/Cargo.toml --target wasm32-unknown-unknown --release` 或 `sdk/rust/build.ps1`。三个 hello-world 产物分别落于 `plugins/hello-world-wasm`、`plugins/hello-world-tinygo`、`plugins/hello-world-rust`，全部零能力声明、仅返回经消毒的 `front_footer` 问候；`internal/wasm` 对三者真实实例化/调用并检查输入站点名 UTF-8。

## 5. 内置与示例清单

| 目录 | 层级 | 状态 |
|---|---|---|
| `internal/app/modules.go`（smtp-mailer/aliyun-sms/qq-login） | L1 | 编译内建，默认禁用；系统级评论关闭由内核提供，不再有 comment-guard |
| `plugins/hello-world` | L2 | 可启用前页脚示例，使用 `blog.on/util/option_get` |
| `plugins/hello-world-wasm` / `hello-world-tinygo` / `hello-world-rust` | L3 | 三个语言 SDK 的真实零能力页脚示例，已签名，产物均在 wazero 实际执行测试 |
| `web/themes/wasm-demo` | theme-renderer 主题 | 已签名前台主题，含精简 Markdown 渲染示例；篡改包回退测试 |
| `sdk/` | SDK/开发工具 | AssemblyScript/TinyGo/Rust 源码与锁定构建脚本；不参与运行时 |
| `internal/signature` + `tools/signpack` | 供应链 | Ed25519 验签运行时 + 离线密钥/签名/验签工具；不新增模块依赖 |

## 6. 迁移与文档同步

新增钩子、宿主 API 或渲染器 ABI 时，必须同时更新本文件与 [THEMES.md](THEMES.md)，并跑 `go test ./internal/hook ./internal/lua ./internal/wasm ./internal/app ./internal/signature`（涉及渲染再加 `./internal/markdown ./internal/render`）。本次汇编同步覆盖 `clock` 能力与 `time_now`、`abort` 运行时支持、`_initialize` reactor、`default_options` 启用补缺与内核设置页、`package.sig` 规范/受信公钥/门禁、三语言 SDK 与 `wasm-demo`；`/bangumi` 兼容路由与 `plugin_page` 视图、`DoOwned` 归属过滤、总线尊重父 deadline、Wasm 网络调用预算（默认 6s/上限 10s、单次 `http_fetch` 5s）与 `http_fetch` 固定失败分类/双栈 IPv4 优先。2026-12 本轮文档同步：评论关闭改为内核系统级（移除 `comment-guard` L1 行与 `comment-close` 示例，保留评论钩子扩展点并注明内核强制顺序）；移除随附 `bangumi-wall`（L3 清单示例改为通用 slug、L2/L3 清单与 AssemblyScript SDK 目标仅为 `hello-world`/`theme-renderer`，随附签名包改为三个 hello-world 与 `wasm-demo`，`/bangumi` 兼容路由明确为可选自行上传已签名包，默认主题不再预载其 CSS）；补充非内置插件启用/禁用均可卸载、L1 内置不可卸载且重验当前密码；`admin-5` 等后台模板契约变更见 [THEMES.md](THEMES.md)。2026-12-21 M26 文档同步：插件自有 CSS/JS 归 `<PluginDir>/<slug>/assets/` 并由内核在 `front_head`/`front_footer` 自动注入（不新增模板上下文，`front-1`/`admin-5` 不变）；插件上传白名单新增 `.js`（仍拒绝 `.html`/`.php` 等）、静态路由仅 `/plugins/<slug>/assets/`；插件资源默认受 `require_signed_packages` 包签名门禁（关闭后仅未签名放行、无效签名仍拒）；`wasm-demo` 删除 `assets/bangumi-wall.css` 与 header 引用并以 `release-2027` 新公钥重签（保留 `release-2026` 验签三个 hello-world 包），`.gitattributes` 对四个已签名包目录标记 `-text` 防换行破坏签名；详见 `internal/app/plugin_assets_test.go`。2026-12-21 M28–M30 安全审阅同步：Lua/Wasm 强制插件清单 `slug` 与目录名绑定（不一致写 `plugin.slug_mismatch` 审计并拒绝加载）、`post_pre_save` 改写结果复验长度与封面白名单、内置 SMTP/Aliyun/QQ 设置页与 SMTP 测试发送服务端重验当前密码（表单 `data-confirm-password`）、插件卸载/孤儿清理移除 `wasm_grants_<slug>` 与图片授权派生键、`comment_write_allowed` 在回调异常/超时/非布尔结果时按 fail-close 拒绝；相关测试见 `internal/app/security_hardening_fixes_test.go`、`internal/app/security_sandbox_fixes_test.go`、`internal/lua/slug_binding_test.go` 与更新后的 `internal/app/reauth_coverage_test.go`。原 `PHP/` 插件开发文档（已归档至 `legacy/`，加入 `.gitignore`）仅用于行为对照，不描述 Go 扩展。
