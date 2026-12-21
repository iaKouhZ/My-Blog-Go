# My-Blog Go 迁移实施计划

> 版本：v1.1（2026-12-17）
> 源系统：`github.com/iaKouhZ/My-Blog`（零框架 PHP 7.4+ / MySQL 5.7 / PDO，等保二级设计）
> 依据文档：源仓库 `README.md`、`AGENTS.md`、`core/Schema.php`；1Panel《Go 运行环境》文档
> 本计划与原仓库 `AGENTS.md` 的关系：Go 版继承其安全水位（§3、§7）作为验收基线，PHP 专属约束（7.4 语法、禁 Composer 等）由对应的 Go 工程约束替代。
> v1.1 变更：① 渲染架构改为"解析下放主题、消毒留内核"，新增渲染器注册表与 `theme-renderer` 扩展类别；② 前台/后台统一为**模板级主题机制**，新增后台视图组件化、安全组件强制注入与安全模式回退；③ 里程碑重排为 M0–M10。
> 2026-12 现状勘误（本计划保留 v1.1 蓝图历史语境；与当前实现冲突处以本注及 README/docs 为准）：① 评论关闭已改为**系统级**由内核强制（单篇 `options.comment_closed_posts` + 全站 `options.comments_closed`，后台 `admin-5` 契约），不再有 `comment-guard` L1 模块或 `comment-close` L2 示例，评论相关钩子仅作为扩展点保留；② `bangumi-wall` 不再随仓库/发布包/SDK 构建产物附带，默认主题不再加载其 CSS，内核保留 `GET/HEAD /bangumi` 兼容路由与 `plugin_page` 视图供管理员自行上传已签名包；当前随附已签名包为 `plugins/hello-world-wasm`、`hello-world-tinygo`、`hello-world-rust` 与 `web/themes/wasm-demo`；③ 文章/评论/用户列表内联 POST 操作通过白名单校验的 `return` 字段保留筛选/分页（缺失/非法回退旧目标）；④ 非内置插件启用/禁用均可直接卸载（仍重验当前密码与 CSRF，L1 内置不可卸载），导航设置支持顶级项拖拽排序（`nav_order` 整型白名单校验，子项随顶级移动）；⑤ AssemblyScript SDK 构建目标现为 `examples/hello-world.ts`、`examples/theme-renderer.ts`（无 bangumi-wall 目标）；⑥ PHP 迁移专用文件（原 `PHP/`、`migrations/` 基线 SQL、`scripts/`、`assets/langs/` 与未被 Go 引用的 PHP 后台资产）现归档于 `legacy/` 并加入 `.gitignore`，不跟踪、不入发布包，下文历史路径中的 `PHP/`、`migrations/`、`scripts/`、`assets/langs` 均指归档前位置，运行时建表/升级以 `internal/schema` 内嵌 Go DDL 为准；⑦ 2026-12-21 M28 全面安全审计（未发现高危/阻断）与 M29/M30 修复已合并，详见 README 与 `docs/SECURITY-COMPLIANCE.md`。

---

## 1. 目标与原则

1. **安全水位不回退**：原系统按等保二级（GB/T 22239-2019）落地的全部控制项，在 Go 版逐条复现并配测试；任何"先上线再补"的安全项都不允许。
2. **数据库不动**：沿用现有 9 张表（8 张固定 + 按需 `password_history`），不新增表、不改字段，支持 PHP/Go 同库双跑与秒级回滚。
3. **单二进制部署**：`CGO_ENABLED=0` 静态编译，Lua/Wasm 运行时均为纯 Go 依赖，不引入外部服务；1Panel Go 运行环境直接承载。
4. **扩展能力分级**：按插件可信度与能力需求分三层承载（内置模块 / Lua 轻量钩子 / Wasm 沙箱插件），取代 PHP"上传即可执行、进程全权"的单一模型。
5. **可灰度、可回滚**：切流只改反向代理，不做不可逆数据变更。
6. **解析下放、消毒留内核**：内核只存储与输出文章原文；Markdown/LaTeX 等解析由主题渲染器（内核默认渲染器或主题自带 Wasm 渲染扩展）完成；**服务端白名单消毒、外链图片白名单与降级、CSP 生成是内核强制终点，任何主题不可绕过**。
7. **前后台统一模板级主题**：前台与后台共用同一套主题包机制（模板 + 静态资源 + JSON 语言包 + 可选渲染扩展）；后台安全组件由内核强制注入，登录/初始化页不开放主题化，保留安全模式回退。

## 2. 现状盘点（迁移基线）

| 维度 | 现状 | 迁移影响 |
|---|---|---|
| 架构 | 零框架 PHP，单入口 `index.php` + `Router`；后台 `user/`；安装向导 `install/` | 伪静态（`/post/1.html`）与兼容模式（`index.php?r=`）两套 URL 均须保留 |
| 数据 | MySQL 5.7.44+；users / posts / comments / categories / options / verify_codes / logs / plugin_data + 按需 password_history；含生成列 `phone_identity`、ENUM、utf8mb4 | schema 原样保留是降风险最大抓手 |
| 内核 | `Front`(44KB)、`Markdown`(28KB)、`Auth`(27KB)、`Theme`(23KB)、`Plugin`(21KB)、`ExternalMedia`(19KB)、`DB`(19KB) 等 39 个文件 | Markdown 保真与扩展机制是工作量、风险双高点 |
| 渲染 | 内核自研 Markdown 解析器（Callout/KaTeX/表格公式），**主题可选注册自定义解析器**；渲染后统一服务端白名单过滤 | Go 版将此约定接口化：渲染器可替换，消毒不可替换 |
| 扩展 | WP 风格 Hook；插件 zip 上传安装（PHP 基线插件 smtp-mailer、aliyun-sms、qq-login、comment-guard、hello-world、custom/bangumi-wall；Go 版映射与当前随附清单见 §5.7 及顶部 2026-12 勘误） | 按三层扩展模型分别迁移（见第 5 章） |
| 安全 | bcrypt、登录锁定、IP 限流、CSRF、CSP 外链白名单、审计只增、zip 安全、验证码原子消费、统一输入校验等 | 第 7 章逐条对照复现 |
| 前端 | layui / Vditor / KaTeX / highlight.js 全本地化（`assets/vendor/`） | 静态资源复用；后台 layui 交互约定纳入后台主题契约 |

## 3. 目标架构与技术选型

延续源项目"零框架、零重型依赖"精神：

| 层 | 选型 | 对应 PHP 机制 |
|---|---|---|
| HTTP | Go 1.22+ 标准库 `net/http` 增强型 `ServeMux`；路由超预期再引 `chi`，不引全家桶 | `index.php` + `Router` |
| 模板 | `html/template`（上下文自动转义） | 原生 PHP 模板 + `e()` |
| 数据库 | `database/sql` + `go-sql-driver/mysql`，不用 ORM | PDO 预处理 |
| 密码 | `golang.org/x/crypto/bcrypt` | `password_hash`/`password_verify` |
| 渲染 | 渲染器注册表 + 默认渲染器（goldmark 扩展管线）；主题可注册 Wasm 渲染扩展 | `core/Markdown.php` + 主题自定义解析器回调 |
| 消毒 | `bluemonday` 白名单 + 外链图片降级 + CSP，内核统一出口 | 渲染后服务端白名单过滤 |
| 轻量插件 | `gopher-lua`（纯 Go Lua 5.1） | PHP Hook 插件（轻量类） |
| 沙箱插件 | `wazero`（纯 Go Wasm 运行时，零 CGO） | PHP Hook 插件（复杂/第三方类） |
| 配置 | 环境变量 + 可选 `.env` | `config.php` |

目录结构：

```
cmd/myblog/main.go          唯一入口（对应 index.php + user/index.php）
internal/
  router/  front/  admin/   路由、前台、后台
  auth/  csrf/  session/    认证、CSRF、会话
  db/  schema/  option/     数据访问、建表、选项
  logger/  ratelimit/       审计日志、限流
  render/                   渲染器注册表、统一消毒出口（白名单+CSP）
  markdown/                 默认渲染器：goldmark 扩展集（Callout/公式/表格）
  theme/                    前后台主题加载、校验、i18n、安全模式
  extmedia/  upload/        外链白名单 + CSP、上传
  verify/                   验证码服务
  module/                   内置扩展模块（smtp/sms/qqlogin；评论关闭为内核系统级，commentguard 已移除）
  hook/                     进程内事件总线（对应 Hook.php）
  lua/                      Lua 钩子运行时（沙箱）
  wasm/                     Wasm 插件运行时（wazero 宿主，含 theme-renderer）
web/themes/
  default/                  默认前台主题（模板 + 静态资源 + langs/*.json + theme.json）
  admin-default/            默认后台主题（布局 + 组件 + 页面，契约随内核版本）
assets/vendor/              沿用现有本地化 JS/CSS
plugins/                    Lua/Wasm 插件包（运行时数据，非 Go 源码）
legacy/                     归档的 PHP 迁移基线（原 PHP/、migrations/、scripts/、assets/langs 及 PHP 后台资产；已加入 .gitignore，不跟踪/不入包）
```

请求生命周期：OpenResty（TLS 终止、反代）→ Go 中间件链（安全头 → 客户端 IP → 会话 → 限流 → CSRF）→ 路由 → 控制器 → 服务层 → `database/sql`。

渲染管线（内容页专用路径）：**原文（DB）→ 当前主题渲染器（默认 goldmark / 主题 Wasm 扩展）→ 候选 HTML → 内核统一消毒（bluemonday 白名单 + 外链图片检查与降级）→ 主题模板输出 + CSP 响应头**。消毒出口是唯一路径，渲染器没有任何直通输出的通道；LaTeX 服务端仅做 `$...$` 占位保护（表格切分等规则随渲染器走），浏览器端 KaTeX 渲染不变。

## 4. 关键架构决策

### 4.1 数据库不动，同库双跑

- Go 版直接读写现有表；ENUM、生成列、`plugin_data` 限流命名空间（`__core_throttle`）全部沿用。
- DSN 必须带 `parseTime=true&loc=Local&charset=utf8mb4`；显式处理 `DATETIME` 时区。
- `NULL` slug/email 用 `sql.NullString`；手机号空串 ↔ `phone_identity` 生成列行为不变。
- 两版会话不互通（切流后需重新登录，提前公告）；限流计数共用 `plugin_data`，无缝衔接。
- 正文始终存 Markdown 原文，渲染结果不落库，换主题/换渲染器无需回填历史内容（与原系统一致）。

### 4.2 配置走环境变量，取消 Web 根目录 config.php

- 生产配置全部由 1Panel 运行环境的环境变量注入（见附录 A），敏感项不入库、不进代码。
- 首启自举：检测库表，缺失则按 `Schema.php` 定义幂等建表；管理员账号经 `myblog -init-admin` CLI 或首访一次性初始化页（带安装锁文件）创建；口令强度校验与原版一致。

### 4.3 前后台统一模板级主题机制

**主题包结构（前后台同构）：**

```
theme.json            元数据：slug、版本、类型(front|admin)、依赖内核契约版本、
                      renderer(可选，声明自带 Wasm 渲染扩展)、client_render(可选，见下)
templates/            html/template 模板；后台主题为 layout/ + components/ + pages/
assets/               主题静态资源（JS/CSS/图片，随包本地化）
langs/*.json          语言包（替代原可执行 PHP 语言包）
external-media.json   可选，外链图片主机声明（沿用原授权确认机制）
renderer.wasm         可选，theme-renderer 扩展（见 5.5）
```

**渲染器选择**：主题未声明 `renderer` 时使用内核默认渲染器；声明后由主题 Wasm 扩展接管解析，出口仍强制消毒。`client_render=true` 表示纯客户端渲染模式（内核仅输出原文，主题自行 JS 渲染）：仅在主题清单显式声明时允许，启用界面给出 **SEO 与存储型 XSS 风险提示**；该模式下 CSP 与外链图片白名单仍由内核强制，且默认主题永不使用此模式。

**后台模板级主题的硬约束：**

1. **视图三层抽象**：布局（layout）+ 组件（components）+ 页面（pages）。11 个后台模块的模板上下文契约随内核版本冻结（对应原 `themes/README.md` §3 上下文表），layui 表格/弹层等 JS 交互约定同属契约。
2. **安全组件内核强制注入**：CSRF 隐藏域、密码重验弹窗、权限标记、审计字段等以内核模板函数输出（如 `{{ csrfField }}`）；主题启用前静态校验必需组件调用齐全，缺失即拒绝启用；服务端校验独立兜底，不依赖模板。
3. **登录页 / 初始化页不参与主题化**：仅开放 logo 与配色变量，防止登录页钓鱼。
4. **安全模式回退**：`?safe_mode=1`（仅管理员会话有效）与配置文件/环境变量强制默认主题双通道，主题 bug 不会把管理员锁在后台外；前台主题异常时自动降级默认主题并写审计。
5. zip 上传白名单仅放行模板/静态/JSON/wasm 条目，沿用 `ZipSafe` 全部防护（路径穿越、反斜杠、隐藏文件、符号链接、展开大小上限），解压失败整体清理。

### 4.4 伪静态规则整体退役

- 原 `.htaccess` / `nginx.conf.example` / `bt-panel.rewrite.conf` 三套规则的核心职责（路由分发、禁执行、敏感文件防护）由 Go 路由器与"非 Web 根目录存储"天然承接：Go 进程只暴露显式注册的路由，`uploads/` 由只读静态处理器输出，无脚本执行概念。
- OpenResty 侧仅保留反向代理与通用安全头，不再维护伪静态规则。

---

## 5. 分层扩展体系（核心设计）

### 5.1 三级模型

| 层级 | 载体 | 可信度假设 | 能力边界 | 安装方式 | 承载对象 |
|---|---|---|---|---|---|
| L1 内置模块 | Go 源码，编译进二进制 | 完全可信（等同内核） | 全能力，但须走内核服务层接口 | 随版本发布，后台开关配置 | smtp-mailer、aliyun-sms、qq-login（评论关闭已改由内核系统级提供，不再有 comment-guard） |
| L2 Lua 轻量钩子 | `.lua` 脚本 + `plugin.json` | 半可信（管理员主动安装） | 仅白名单宿主 API；无网络、无文件、无任意 SQL、无 OS 能力 | 后台上传 zip，启用后生效 | 内容微调、小工具类插件（示例 `hello-world`；系统级评论关闭由内核提供） |
| L3 Wasm 沙箱插件 | `.wasm` + `plugin.json`（能力声明） | 不可信/第三方 | 默认零能力；每项能力显式声明、管理员授权；资源硬限额 | 后台上传 zip，授权确认后启用 | 需外部数据的复杂插件（如管理员自行上传的 `bangumi-wall`）、主题渲染扩展；随附示例为 hello-world 三语言与 `wasm-demo` |

统一约束：

- 三层共用一套**钩子事件总线**（`internal/hook`），事件定义与执行顺序对所有层一致；L1 直接注册 Go 函数，L2/L3 由运行时适配器注册。
- **安全敏感能力只开放给 L1**：注册验证码发送渠道（原 `register_verify_provider`）、认证流程介入、用户角色变更、任意 SQL、文件写、模板注入后台管理页。L2/L3 一律不可注册上述能力。
- 钩子分两类，失败策略不同：
  - **拦截型**（如 `comment_pre_save`、`post_pre_save`）：插件异常/超时默认 **fail-close**（拒绝本次写入），写审计，防止管制插件失效被旁路；
  - **展示型**（如 `front_head`、`front_footer`、文章渲染过滤器）：插件异常/超时 **fail-open**（跳过该插件输出），记录日志，不拖垮整页。
- 所有插件操作（上传/启用/禁用/授权/配置变更/卸载）写审计日志；启用与配置变更需管理员密码重验（沿用原敏感操作重验机制）。

### 5.2 L1：内置模块

- 每个模块实现统一接口：

```go
type Module interface {
    Slug() string                 // smtp-mailer 等，沿用原 slug
    Register(h *hook.Bus) error   // 注册钩子与后台设置页
    DefaultOptions() map[string]string
}
```

- 模块启用状态存 `options`，配置存 `plugin_data`（scope=global），与原表结构兼容。
- 验证码渠道通过内核 `verify.Provider` 接口注册，内核对能力的探测只认接口注册，不硬编码模块名（对应原红线 §4.3）。
- aliyun-sms 的 HMAC-SHA1 RPC 签名客户端用 Go 标准库实现（`crypto/hmac` + `net/http`），无第三方 SDK。

### 5.3 L2：Lua 轻量钩子运行时

**沙箱约束（实现即测试）：**

1. 每个插件独立 `lua.LState`；**不加载** `os`、`io`、`debug`、`package` 库，`dofile`/`loadfile`/`require` 不可用；`string`/`table`/`math` 等基础库保留。
2. 执行限制：`LState.SetContext(ctx)` 超时取消（默认 50ms/次钩子，可配上限 200ms）+ 指令计数 hook 防死循环；内存以 `LState` 上限与插件数上限控制。
3. 数据进出仅经 ctx 表（值拷贝，不共享引用）；插件返回值决定拦截/修改/放行。
4. 无网络。确需外部数据的需求一律引导到 L3。
5. 插件崩溃（Lua error）由运行时 recover，按钩子类型执行 fail-close/fail-open，不影响主进程。

**宿主 API（白名单，初版）：**

| API | 说明 |
|---|---|
| `blog.on(hook, fn)` | 注册钩子回调，hook 名白名单校验 |
| `blog.log(action, result, detail)` | 审计日志（对应 `plugin_log()`，detail 强制脱敏） |
| `blog.option_get(key)` / `blog.option_set(key, value)` | 限定本插件 slug 的 `plugin_data` 读写 |
| `blog.t(key, ...)` | 插件 i18n（对应 `plugin_t()`） |
| `blog.util.*` | 纯函数工具：HTML 转义、slug 校验、时间格式化 |

明确**不提供**：`db.query`、`http`、`file`、`os.execute`、用户密码/会话相关任何读写。

**示例（L2 页脚问候，对应随包 `plugins/hello-world`）：**

```lua
-- plugins/hello-world/plugin.json: {"slug":"hello-world","hooks":["front_footer"]}
blog.on("front_footer", function(ctx)
    local greeting = blog.option_get("greeting") or "Hello from Lua"
    return { html = '<div class="lua-hello"><p>' .. blog.util.html_escape(greeting) .. '</p></div>' }
end)
```

（原 `comment-close` 示例已于 M20 移除；评论关闭由内核 `options.comments_closed`/`comment_closed_posts` 系统级强制，`comment_pre_save` 等钩子仍作为扩展点保留。）

**包格式：** zip 内含 `plugin.json`（slug、版本、hooks 清单、默认配置）、`main.lua`、可选 `langs/*.json`。zip 安全检查与主题包一致；条目白名单仅 `.json/.lua/.md`。

### 5.4 L3：Wasm 沙箱插件运行时（wazero）

**隔离模型：默认零能力（deny-by-default）。**

- 不挂载 WASI 文件系统、环境变量、sockets、时钟随机源（按需单独授权）；stdout/stderr 重定向到插件日志缓冲并脱敏。
- 资源硬限额：内存页上限（初版 16 MiB）、单次钩子执行超时（context + `WithCloseOnContextDone`）、并发实例数上限、插件存储配额。
- 插件只能调用显式注册的宿主模块函数；无法访问进程内其他内存。

**能力声明与授权（沿用并推广原 `external-media.json` 的确认机制）：**

`plugin.json` 示例（L3 清单通用形态，非随附包）：

```json
{
  "slug": "sidebar-feed",
  "version": "1.0.0",
  "hooks": ["front_sidebar"],
  "capabilities": {
    "storage": true,
    "http_fetch": ["api.example.com"],
    "ext_media": ["cdn.example.com"]
  }
}
```

- 管理员启用插件时，界面逐项展示声明的能力（存储 / 外联主机 / 外链图片主机），可只授权子集；授权绑定**当时的清单摘要 + 确认快照**，插件升级或清单变更须重新确认（对应原 ExternalMedia 授权逻辑）。
- `http_fetch` 经宿主实现：目标主机必须在已授权清单内；强制 HTTPS、超时、响应大小上限；DNS 解析后校验目标 IP，拒绝内网/环回/链路本地地址，防 SSRF；请求与结果留审计。
- `ext_media` 授权并入全站外链图片白名单，文章页/独立页 CSP `img-src` 仍由同一份白名单生成，禁止另写死域名。

**宿主 API（初版）：**

| API | 说明 |
|---|---|
| `hook_register(name)` / 回调导出 | 钩子注册，名称白名单 |
| `log_write(action, result, detail)` | 审计日志 |
| `storage_get(key)` / `storage_set(key, value)` | 本插件 `plugin_data` 读写 |
| `http_fetch(req) -> resp` | 受控外联（需能力授权） |
| `render_data_get(name)` | 读取当前页面只读上下文（文章 ID、站点名等白名单字段） |

不提供：任意 SQL、认证/会话/角色相关接口、文件系统、原始 socket。

**插件开发**：可用 Go（TinyGo）、Rust、AssemblyScript 编写，仓库提供 SDK 与示例（`plugins/hello-world-wasm`/`hello-world-tinygo`/`hello-world-rust`、L2 `plugins/hello-world` 与 `web/themes/wasm-demo`）；`bangumi-wall` 不再随附，仅保留内核 `/bangumi` 兼容路由与 `plugin_page` 供自行上传已签名包。

### 5.5 主题渲染扩展（theme-renderer）

复用 L3 Wasm 沙箱，但契约与授权独立，**不接受普通 L3 插件注册**：

- **接口契约**：`render(source: string, ctx: RenderContext) -> string`，输入为文章 Markdown 原文与只读上下文（文章 ID、语言、站点设置白名单子集），输出为候选 HTML 字符串。
- **能力裁剪**：渲染扩展**无任何网络能力**（`http_fetch` 不可声明）、无存储写需求默认关闭；资源限额与 L3 相同，单次渲染超时默认 200ms；渲染异常时回退内核默认渲染器并写审计（属展示型 fail-open）。
- **强制消毒**：返回值只能流入内核统一消毒出口；接口层面不提供任何"已消毒直出"通道。消毒后由 `extmedia` 完成外链图片检查与降级，CSP 照常生成。
- **LaTeX 边界**：渲染器负责公式占位与保护（如 `$...$` 切分、表格内公式规则），浏览器端 KaTeX 由主题 assets 引入，内核不感知公式语义。
- **开发路径**：Rust（comrak / pulldown-cmark）或 TinyGo（goldmark）编译 Wasm；内核默认渲染器与主题扩展共用同一套渲染 diff 测试集，保证保真度可度量。
- 授权流程：随主题启用一并展示（"该主题自带渲染器，将接管正文解析"），主题切换/渲染器文件变更须重新确认。

### 5.6 插件/主题上传与供应链安全基线

- 上传入口仅管理员可用：CSRF + 密码重验 + 审计；zip 全条目白名单校验（类型、大小、数量、展开后总大小上限），拒绝路径穿越、反斜杠、隐藏文件、符号链接与特殊类型条目。
- 插件与主题默认**不启用**，启用时展示能力清单与授权确认；禁用/卸载即撤销其钩子与外链授权。
- 后台主题启用前必须通过安全组件完整性校验（见 4.3）；校验结果与启用动作写审计。
- 预留包签名校验能力（Ed25519 公钥内置），一期不强制，二期对 L3 插件与主题渲染扩展开启"仅安装已签名包"开关。
- 审计覆盖：上传、启用、禁用、授权变更、配置变更、运行时异常、能力拒绝事件。

### 5.7 原插件迁移映射

| 原插件 | 目标层级 | 说明 |
|---|---|---|
| smtp-mailer | L1 | 验证码/通知发信，注册 `verify.Provider`（email） |
| aliyun-sms | L1 | 标准库实现 RPC 签名客户端，注册 `verify.Provider`（sms） |
| qq-login | L1 | state 签名、一次性消费、绑定锁、IP 限流全流程复刻 |
| comment-guard | 内核系统级功能（M20 起） | 评论关闭改由内核 `options.comments_closed`/`comment_closed_posts` 独立强制（admin-5），不再作为 L1 模块或 L2 示例随包 |
| hello-world | L2 + L3 示例 | 双形态教学插件（`plugins/hello-world` 与三种语言 Wasm hello-world） |
| custom/bangumi-wall | L3（可选自行上传） | 曾作为 `http_fetch` + `ext_media` 能力声明的标杆案例；M21 起不再随仓库/发布包/SDK 附带，管理员自行签名上传后 `/bangumi` 兼容路由与 `plugin_page` 可用 |
| 主题自定义 Markdown 解析器 | theme-renderer | 原"主题注册解析回调"机制的 Wasm 化，消毒顺序不变 |

---

## 6. 数据库兼容策略

- 归档于 `legacy/` 的基线 SQL（原 `migrations/001_baseline.sql`，归档前与 PHP `core/Schema.php` 逐字段一致）含 `phone_identity` 生成列与唯一索引、`logs.idx_created`；安装幂等，可重复执行；运行时建表/升级由 `internal/schema` 内嵌 Go DDL 完成，不读取归档 SQL。
- 不新增表、不改字段；L2/L3 插件与主题的启用状态、授权快照、版本记录均存 `options` / `plugin_data`。
- 表名统一经 `DB.table()` 等价封装加前缀并校验标识符；业务值全部预处理绑定。
- 升级路径：存量 PHP 站直接指向原库；新站首启自动建表。无双向迁移，回滚零成本。

## 7. 安全迁移清单（验收硬指标）

对照原 `AGENTS.md` §3/§7 逐条落地，每条配 Go 测试：

| 控制项 | Go 实现要点 |
|---|---|
| 口令哈希 | 存量 `$2y$` bcrypt 哈希用 `x/crypto/bcrypt` 直接验证（M1 先做兼容性测试）；登录成功后透明重哈希 |
| 口令策略 | 四入口统一校验：8–64 位、四类字符至少三类、不含用户名、弱口令黑名单；改密验原密码，敏感操作重验 |
| 登录锁定/限流 | `login_fail`/`locked_until` 原子自增 + 事务内 `SELECT ... FOR UPDATE` 重读裁决；IP 限流沿用 `plugin_data`，IPv6 /64 归一；锁内读最新计数 |
| 会话 | 服务端会话（随机 256 位 ID）；Cookie `HttpOnly` + `SameSite=Lax` + HTTPS 下 `Secure`；登录轮换 ID；30 分钟空闲超时；改密后口令指纹失配使其余会话失效；登出销毁 |
| CSRF | 每会话 token，写操作仅 POST 并统一中间件校验，登录后轮换 |
| SQL 注入 | 全量预处理绑定；排序/LIMIT/表名白名单或整型强转 |
| XSS | `html/template` 自动转义 + 候选 HTML 统一 `bluemonday` 白名单；`<script>` 内 JSON 采用 HEX 转义输出 |
| 渲染边界 | **任意主题/渲染扩展（含恶意样本）输出均强制经过消毒与外链检查**；渲染器无直出通道；`client_render` 主题启用时展示风险警告且 CSP 不放宽 |
| CSP/安全头 | 中间件统一输出 `nosniff`/`SAMEORIGIN`/`Referrer-Policy`；文章页 `img-src` 由外链白名单生成，默认 `'self' data:` |
| 后台主题安全 | 安全组件缺失即拒绝启用；登录/初始化页仅允许 logo 与配色变量；安全模式可强制回退默认主题；主题异常自动降级并审计 |
| 上传 | `http.DetectContentType` + 图片解码双重校验（jpg/png/webp/gif）、单边/总像素上限、内容哈希命名 + 秒传去重 |
| 审计日志 | `logs` 只增，DB 层不提供 UPDATE/DELETE 方法；查询/导出留痕；CSV 公式注入中和；脱敏规则含 `content` 快照例外；留存默认 180 天、下限 180 天 |
| 客户端 IP | 单点 `ClientIP()`，默认仅 `RemoteAddr`；`ip_header_enabled=1` 时才解析 XFF 首跳并校验，默认关闭 |
| 验证码 | 发送/核验共用目标锁；事务内裁决最新记录、原子消费、错满作废（缺省 2，内核钳制 1–5）；无预检接口 |
| 角色红线 | 公开注册仅 `user`；`editor`/`admin` 仅后台授予；所有后台动作服务端鉴权 |
| 错误处理 | 生产模式统一 404/500，不泄露路径/SQL/堆栈；无 `@` 抑制的对应物，错误必须处理或记录 |
| 默认安全水位 | 锁定 5 次/10 分钟、会话 30 分钟、日志 180 天、IP 标头关闭、debug 关闭、密码过期/历史预留且默认关闭 |

工程防线：`go test -race`、`gosec`、`govulncheck` 进 CI；原 PHP 安全回归用例（锁定并发、验证码重放、限流计数、路径防护等）逐条翻译为 Go 表驱动测试；**本轮必须补做真实 MySQL 并发测试**（源项目未覆盖）。

---

## 8. 里程碑与验收

| 里程碑 | 内容 | 工期估算 | 验收标准 |
|---|---|---|---|
| M0 基线冻结 | 导出 schema/选项基线；整理安全用例清单；Go 骨架、CI、静态构建 | 2–3 天 | 空壳二进制在 1Panel 跑通 |
| M1 只读前台 | 文章/页面/分类/归档/搜索/评论展示（默认渲染器雏形）；两套 URL 模式；bcrypt 兼容验证 | 1 周 | 存量数据只读渲染一致；哈希验证测试通过 |
| M2 认证与用户 | 登录/注册/找回密码、会话、锁定限流、角色、验证码服务 + SMTP | 1 周 | 认证类安全用例全绿 |
| M3 后台管理与视图组件化 | 11 个后台模块；**视图三层抽象（布局+组件+页面）与模板上下文契约冻结**；安全组件内核注入；layui/Vditor 接入 | 1.5–2 周 | 全部动作服务端鉴权 + CSRF 测试通过；默认后台主题完整可用 |
| M4 上传与外链媒体 | 图片上传、外链白名单 + CSP、zip 安全 | 3–5 天 | 恶意样本（伪装图片、穿越 zip）全部拦截 |
| M5 渲染器体系 | 渲染器注册表与接口、默认 goldmark 渲染器（Callout 13 类/KaTeX/表格公式）、**统一消毒出口**、渲染 diff 测试集 | 1–2 周（可与 M3 并行） | 存量文章渲染 diff 零非预期差异；恶意渲染输出强制消毒测试通过 |
| M6 主题系统 | 前后台模板级主题包机制、主题校验与启用、后台安全组件完整性校验、登录页白名单定制、安全模式回退、主题 i18n；默认前台主题迁移 | 1.5–2 周 | 自制前/后台主题可安装切换；缺组件主题被拒；安全模式生效 |
| M7 内置模块 | aliyun-sms、qq-login（comment-guard 后于 M20 改由内核系统级实现，不再作为 L1 模块）；模块接口与后台设置页 | 1 周 | 原插件功能用例通过；QQ OAuth 流程联调 |
| M8 Lua 运行时 | 钩子总线接入、沙箱、宿主 API、`hello-world` 示例（`comment-close` 已移出随附示例） | 1 周 | 逃逸/死循环/超时/内存测试全拦截 |
| M9 Wasm 运行时 | wazero 宿主、能力授权流程、受控 http_fetch、**theme-renderer 契约与示例渲染扩展**、三语言 hello-world；外部数据插件标杆后于 M21 移除不再随附 | 1.5–2 周 | SSRF/越权/资源耗尽测试通过；主题渲染扩展回退与重新确认生效 |
| M10 安全回归 + 割接 | 全量安全用例、真实 MySQL 并发压测、等保 §7 自查、灰度与回滚演练 | 1 周 | §7 自查表全过；回滚演练成功 |

总量约 **9–13 周**（单人）。裁剪路径：M9 降为二期（首版无 Wasm 插件与主题渲染扩展，仅默认渲染器），工期缩至约 8–11 周。

## 9. 1Panel 部署方案

依据 1Panel《Go 运行环境》文档能力：创建运行环境（选择 Go 版本、运行目录、启动命令、环境变量），列表页启停/重启/编辑/删除/查看日志。

1. **构建**：CI 或本地 `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o myblog ./cmd/myblog`；二进制 + `web/` + `assets/` 上传至运行目录（如 `/opt/myblog`）。Lua/Wasm 运行时均编译进二进制，无额外运行时依赖。
2. **运行环境**：启动命令 `./myblog -addr 127.0.0.1:8080`；环境变量按附录 A 注入。MySQL 用 1Panel 应用商店 MySQL 5.7/8.0，灰度期与 PHP 版同实例同库。
3. **网络**：Go 仅监听回环；1Panel 网站（OpenResty）反向代理对外并申请 TLS 证书，满足"后台必须 HTTPS"；Go 按 `X-Forwarded-Proto` 判定下发 `Secure` Cookie；`ip_header_enabled` 默认仍关闭。
4. **持久化**：`uploads/` 与 `plugins/`（Lua/Wasm 包）、`themes/`（用户安装主题）放运行目录外固定路径，避免版本更新丢失；备份纳入面板计划任务。
5. **运维**：日志输出 stdout，用运行环境「日志」查看（文档要求编辑启动命令/环境变量后通过日志确认重启成功）；审计日志表沿用 `mysqldump` 每日导出、异地保留 ≥180 天。
6. **更新**：上传新二进制 → 重启 → 日志确认，秒级完成；无 PHP 时代三套重写规则同步问题。

## 10. 割接与回滚

1. Go 与 PHP 同库并行，Go 先在测试域名全量验证；
2. 灰度：OpenResty 按路径或 Cookie 切部分流量到 Go，观察错误率与审计日志；
3. 全量切流后 PHP 代码保留只读至少一个观察期；
4. **回滚 = 反代指回 PHP**，数据库无变更、无逆向迁移；
5. 公告：两版会话不互通，切流后需重新登录；限流计数共用 `plugin_data` 不受影响；
6. 灰度期间主题与插件在两版各自独立（配置存 `options`/`plugin_data` 的键按版本命名空间隔离，避免 PHP 版误读 Go 版主题清单）。

## 11. 风险与缓解

| 风险 | 等级 | 缓解 |
|---|---|---|
| Markdown 保真（28KB 自研解析器，大量边界规则） | 高 | 建存量文章渲染 diff 测试集，默认渲染器与主题扩展共用，禁止肉眼抽查式验收 |
| 后台模板契约漂移（内核升级破坏第三方后台主题） | 中高 | 契约版本化并写入 `theme.json`，不兼容即拒绝启用并回退默认后台主题；契约变更走文档同步矩阵 |
| 恶意主题钓鱼/XSS | 高 | 登录/初始化页不开放模板；安全组件强制注入；统一消毒出口；`client_render` 显式警告；安全模式回退 |
| Wasm 宿主 API 设计返工 | 中高 | M9 曾用外部数据插件（bangumi-wall，后于 M21 移除不再随附）+ hello-world + 一个真实主题渲染扩展三个案例驱动 API 定型，再开放第三方 |
| Lua/Wasm 沙箱逃逸 | 高 | 默认零能力、最小 API 面；专项逃逸测试；二期对 L3 与渲染扩展强制签名 |
| 并发语义差异（验证码消费、登录计数） | 中 | 真实 MySQL 并发测试补位；事务 + 行锁显式复刻原语义 |
| 插件生态断裂（旧 PHP 插件不可用） | 中 | 迁移说明明确清单；提供 L2/L3/theme-renderer 移植指南与示例 |
| 等保水位回退 | 高 | 第 7 章清单为发布门禁，M10 逐条签字 |

## 12. 测试与发布门禁

- 单元/集成：`go test -race` 全绿；安全用例对照第 7 章逐条存在。
- 渲染专项：存量文章 diff 测试集；恶意渲染器样本（输出 `<script>`、未授权外链图、事件属性）经统一出口后全部中和；`client_render` 主题 CSP 不放宽验证。
- 主题专项：缺安全组件的后台主题拒绝启用；登录页模板不可覆盖验证；安全模式回退验证；主题异常自动降级验证。
- 沙箱专项：Lua 逃逸（os/io/require 不可用）、死循环与超时、内存上限；Wasm 越权调用、SSRF（内网 IP、DNS rebinding）、内存/超时限额；渲染扩展声明 `http_fetch` 被拒绝。
- 并发：验证码并发消费仅一次成功；并发登录失败计数无少计；上传秒传去重并发安全。
- 合规：M10 输出等保 §7 逐条自查表（身份鉴别/安全审计/输入验证/剩余信息保护/数据保密性）。
- 文档同步：沿用原"文档同步矩阵"精神——新增钩子/宿主 API/渲染器接口更新插件与主题开发文档；后台模板上下文契约变更同步主题文档；环境变量变更更新部署文档。

---

## 附录 A：环境变量清单

| 变量 | 说明 | 默认 |
|---|---|---|
| `MYBLOG_DSN` | MySQL DSN，含 `parseTime=true&loc=Local&charset=utf8mb4` | 必填 |
| `MYBLOG_PREFIX` | 表前缀 | `cb_` |
| `MYBLOG_ENV` | `production` / `development` | `production` |
| `MYBLOG_ADDR` | 监听地址 | `127.0.0.1:8080` |
| `MYBLOG_UPLOAD_DIR` | 上传目录（运行目录外） | 必填 |
| `MYBLOG_PLUGIN_DIR` | Lua/Wasm 插件包目录 | 必填 |
| `MYBLOG_THEME_DIR` | 用户安装主题目录 | 必填 |
| `MYBLOG_SAFE_MODE` | `1` 时强制默认前后台主题（安全模式） | `0` |
| `MYBLOG_SESSION_STORE` | `mysql` / `memory` | `mysql` |

安全项（锁定阈值、会话超时、日志留存、IP 标头、debug、密码过期/历史）仍存 `options` 表，后台安全设置维护，默认值不得调低。

## 附录 B：一期范围声明

- 含：默认前台主题与默认后台主题、前后台**模板级**主题机制（含安全组件校验与安全模式）、渲染器注册表 + 默认 goldmark 渲染器 + 统一消毒出口、全部 L1 模块（`smtp-mailer`/`aliyun-sms`/`qq-login`；评论关闭为内核系统级）、L2 Lua 运行时及示例、L3 Wasm 运行时（含 theme-renderer 契约）与 hello-world/`wasm-demo` 随附示例；`bangumi-wall` 标杆移植后于 M21 移除，不再随仓库/发布包/SDK 附带（保留 `/bangumi` 兼容路由与 `plugin_page` 供自行上传已签名包）。
- 不含：其余第三方 PHP 主题/插件移植（逐个另行评估）、多节点部署、L3 插件与渲染扩展强制签名（二期）。
