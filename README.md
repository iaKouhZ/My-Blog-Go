# My-Blog（Go 迁移版 v2.0.0 · 后台 2.0）

这是原零框架 PHP 个人博客的 Go 1.27.5+ 迁移实现。迁移过程中与 PHP 有关、与 Go 运行时无关的部分（原 `PHP/` 源码、`scripts/php_lang_to_json.mjs`、`migrations/` 基线 SQL、`assets/langs/` 的 PHP 语言包与未被 Go 引用的 PHP 后台资产 `assets/admin/{admin.css,admin.js,nav_sort.js,post-save.js}`）已归档至 `legacy/` 并加入 `.gitignore`，不参与 Go 构建/运行，也不进入版本库或发布包。Go 服务位于 `cmd/myblog`、`internal/`、`web/themes/`、`assets/`、`plugins/`，二期 SDK 与签名工具位于 `sdk/`、`tools/signpack/`。

## 已迁移功能

- **后台管理**：文章/评论/用户列表内联 POST 操作经白名单校验的 `return` 保留原筛选与分页（缺失或非法回退旧目标）；非内置插件启用/禁用状态均可直接卸载（仍重验当前密码与 CSRF；L1 内置只可禁用）；导航设置支持顶级项拖拽排序（`nav_order` 整型白名单校验，子项随顶级项移动）；系统级评论关闭（单篇 + 全站）在后台提供简洁开关。
- **前台**：首页、分页、分类、作者、搜索、文章详情、独立页面、标签/归档路由、404；伪静态 `/post/1.html` 与兼容模式 `index.php?r=...` 均由统一 URL 生成器输出；登录、注册、找回密码、评论增改删、验证码发送、前台语言切换；评论关闭为系统级：后台文章编辑页可关闭单篇评论（`options.comment_closed_posts` JSON 数字数组），站点设置可关闭全站评论（`options.comments_closed`，默认 `0`），内核在服务端拦截评论新增/修改/删除，前台隐藏评论表单与操作入口并保留已有评论列表只读展示（界面文案保持简洁）；`GET/HEAD /bangumi` 是内核保留的兼容整页路由，供管理员自行上传已签名 `bangumi-wall` 插件包后使用（插件启用且目录存在时渲染 `plugin_page` 视图，仅按归属触发 `front_sidebar`，未启用/缺失 404，输出经统一消毒与受限 CSP）；`bangumi-wall` 不再随仓库、发布包或 SDK 构建产物附带，默认主题也不再预载其 CSS。
- **默认前台主题**：本地 CSS/JS、KaTeX/highlight.js、深浅色与阅读工具栏、中英 JSON 语言包、备案信息、评论一层回复与本人编辑表单；正文/标题/表单控件使用浏览器默认字体（代码保留等宽字体），支持本文档主题机制。
- **后台默认主题（PHP 风格复刻）**：默认后台基于本地 Layui 2.13.8，按原 PHP 版后台（基线归档于 `legacy/`）视觉复刻为暖白宣纸配色（`#F7F4ED/#F0EDE5/#FBFAF6/#E0DBD0`，主色 `#4A7C7E`）与浏览器默认字体（仅代码保留等宽字体），采用 `layui-layout-admin` 顶栏+浅色侧栏+内容区布局：侧栏品牌、分组导航、底部明暗切换（localStorage 键 `cb-darkmode`，与系统 `prefers-color-scheme` 联动，`html.darkmode` 暗色变量与样式）、顶部用户下拉（个人资料/修改密码/访问站点/退出登录）、卡片/表格/表单/筛选栏/分页/徽章/按钮/密码重验弹层/移动端抽屉；完整覆盖全部 17 个后台页面模板，保持 CSRF、`data-confirm-password` 密码重验、插件一键授权预填、日志筛选/导出、导航管理、Vditor 编辑与封面上传等既有功能；文章/评论/用户列表内联 POST 操作通过白名单校验的 `return` 字段保留原筛选/分页（缺失或非法回退旧目标）；非内置插件在启用或禁用状态均可直接卸载（卸载仍须当前密码重验与 CSRF，L1 内置模块仅可禁用不可卸载）；导航设置支持顶级项拖拽排序（隐藏 `nav_order` 经后端整型白名单校验，子项随顶级项移动）；文章编辑页「关闭评论」与站点设置「关闭全站评论」由内核强制生效。头内暗色预应用由同源外部 `admin-init.js` 完成，所有脚本均为同源外部加载，禁止内联可执行脚本或 `on*` 内联事件。从旧 PHP 风格的 `user/index.php?m=...` 全面迁移到独立 `/admin/...` 路径（例如 `/admin/dashboard`、`/admin/post/list`、`/admin/post/edit?id=1`、`/admin/plugin/list`），**旧后台地址不再兼容、不做跳转，直接 404**。资源继续全部本地化，无运行时 CDN。
- **Vditor 已修复**：后台脚本 `adminSecurityFoot` 改用独立的后台主题标记，内核密码弹窗不再覆盖前台主题状态，避免错误加载 `/themes/default/assets/admin.js` 导致 Vditor 初始化脚本 404；本地 Vditor 3.11.3、Layui、字体与主题样式正常加载，编辑器支持源码/预览分栏、图片上传、提交前正文同步与加载失败时回退等宽 textarea。**严格 CSP 下工具栏图标修复**：Vditor 初始化收尾会同步 XHR 获取 `ant.js` 后创建内联 `script.text` 注入（被 `script-src 'self'` 拦截），并写入 `id=vditorIconScript` 使后续图标加载短路、SVG symbol 缺失；现 `post_edit` 模板在 `index.min.js` 前以同源外部脚本预载本地 `ant.js`（保留 `id="vditorIconScript"`），编辑器配置显式指定 `icon: "ant"`，CSP 仍保持 `script-src 'self'` 不放宽，i18n/Lute/KaTeX 继续走本地外部加载。
- **数据层**：沿用原 8 张基线表（`users/posts/comments/categories/options/verify_codes/logs/plugin_data`）与按需 `password_history`；生成列 `phone_identity`、ENUM、唯一索引、utf8mb4 与 InnoDB；可用同一数据库与 PHP 版并行灰度。
- **零依赖 `.env` 配置**：默认读取工作目录 `.env`（可用 `-env-file` 指定路径、传空字符串禁用）；只接受 `MYBLOG_*` 键，支持注释、引号与常用转义。系统环境变量优先于 `.env`，`.env` 优先于默认值；文件缺失时兼容现有环境注入，显式指定的文件缺失/格式错误/超限则启动失败且报错不回显配置值。仅提供 `.env.example` 模板，真实 `.env` 已被 `.gitignore` 忽略且不进入发布包。可选 `MYBLOG_SECRET_KEY`（32–128 字节、无控制字符）作为插件敏感选项加密与验证码标签的根密钥，未设置时由 `MYBLOG_DSN` 域分离派生；可选 `MYBLOG_INSTALL_TOKEN`（16–128 字节、合法 UTF-8、无控制字符）仅用于临时开放 Web `/install` 初始化，未设置时该路径一律 404、只能本机 `-init-admin` 初始化；`MYBLOG_SMTP_PASSWORD`、`MYBLOG_ALIYUN_ACCESS_KEY_SECRET`、`MYBLOG_QQ_APPKEY`、`MYBLOG_QQ_SECRET` 可注入并优先后台保存值，设置后后台设置页跳过写库且不回显。轮换 DSN/密钥说明见 [DEPLOYMENT.md](docs/DEPLOYMENT.md) §1.2。
- **认证与会话**：bcrypt（透明兼容存量 `$2y$`，登录成功按需重哈希）、服务端 256 位随机会话 ID、MySQL 共享会话（复用 `plugin_data` 保留命名空间，可切内存存储用于开发）、登录/改密轮换 ID、改密后其他会话口令指纹失配、30 分钟空闲超时、登出销毁。
- **安全控制**：CSRF 统一中间件（表单 `_csrf` 缺失时回退 `X-CSRF-Token` 头）、仅 POST 写操作、角色能力点矩阵、四入口口令策略、登录 5 次/10 分钟持久化锁定、IP 与账号多维限流、登录不存在/非活跃账号也执行等价 bcrypt 校验抹平时序、IPv6 /64 归一、原子验证码消费、Web 初始化令牌门禁（`MYBLOG_INSTALL_TOKEN`，未配置时 `/install` 一律 404，令牌校验常量时间比较、10 次/分钟限流、403 审计）、可信代理 CIDR 白名单（`options.trusted_proxy_cidrs`，默认仅回环，决定是否信任 `X-Forwarded-Proto`）、日志脱敏/只增不改/180 天下限/CSV 公式中和/超 5000 条导出截断标记、外链图片白名单与 CSP（后台页面严格 CSP，`script-src 'self'` 无 `unsafe-inline`）、上传真实类型+解码+像素上限+内容哈希秒传去重、zip 安全白名单与原子替换。破坏性后台操作（主题删除、插件卸载/孤儿数据清理、用户封禁/注销、纯角色/状态/强制改密更新、安全设置保存等）须重验当前密码。插件敏感选项（SMTP 授权码、阿里云 AccessKeySecret、QQ APP Key/状态密钥等）以 AES-256-GCM（`enc:v1:`）透明加密落库并兼容历史明文，环境变量注入优先且后台不回显；验证码在既有 `VARCHAR(8)` 列中保存 HMAC-SHA256 前 8 位标签，历史 6 位明文行常量时间兼容核验。M28–M30 安全审阅修复（2026-12-21）：评论拦截型钩子 `comment_write_allowed` 在回调错误/超时/非布尔结果时按 fail-close 拒绝；`WithLock` 增加有界锁槽（容量 8）避免连接池耗尽；后台站点/安全设置模板只传白名单选项（不含 `plugin_*` 密钥）；后台新建用户与内置 SMTP/Aliyun/QQ 设置保存（含 SMTP 测试发送）均须重验当前密码并带 `data-confirm-password`；CSRF/早退路径清理 multipart 临时文件；禁止覆盖当前启用的自定义后台主题；Lua/Wasm 均强制插件清单 `slug` 与目录名一致；QQ 登录检查账号锁定；日志筛选 `LIKE` 转义反斜杠；`clientIP` 仅当直连对端命中 `trusted_proxy_cidrs` 时采信 IP 标头；选项写库失败返回 500 并写失败审计；插件卸载/孤儿清理同步移除 `wasm_grants_` 与图片授权派生键；`post_pre_save` 改写结果经内核复验边界。M13 真实客户端 IP / 1Panel 容器反代（2026-12-22）：`clientIP` 安全边界不变（默认仍只信 `RemoteAddr`，`ip_header_enabled=0`；仅开启且直连对端命中 `trusted_proxy_cidrs` 时采信 `ip_header_name` 首跳，不默认信任私网或 Docker 网段），加固同名多行标头按序取首行首跳、空白/非法/带端口回退 `RemoteAddr`、IPv4-mapped IPv6 归一；后台安全设置页与 `zh_CN`/`en_US` 语言包新增 1Panel/OpenResty 容器反代配置提示（开启信任标头、按实际下发标头选择 `X-Forwarded-For`/`X-Real-IP`、把容器网关 IP 或专用 Docker 网段加入可信代理、同步 `X-Forwarded-Proto`），详见部署文档 §2/§4。
- **渲染边界**：默认 goldmark 渲染器（Callout 13 类及别名、公式占位、表格保护、代码/表格/Callout）、渲染器注册表、bluemonday 统一消毒出口、外链图片降级。任何主题/Wasm 渲染结果都必须经过同一消毒出口。
- **模板级主题**：前后台同构主题包（`theme.json` + `html/template` + `assets/` + JSON `langs/` + 可选 `settings.json`/`external-media.json`/`renderer.wasm`）；后台安全组件完整性校验、密码重验弹窗由内核模板函数提供；`MYBLOG_SAFE_MODE=1` 或管理员会话 `?safe_mode=1` 回退默认主题；主题渲染失败自动降级并写审计；默认前台主题内置 `plugin_page` 视图（供自行上传的 `bangumi-wall` 等 `/bangumi` 兼容整页使用），已签名 `wasm-demo` 等未内置该视图的主题回退默认主题 `plugin_page`。**插件静态资源归插件所有**：启用插件可把自有 CSS/JS 放在 `<PluginDir>/<slug>/assets/`，由内核在 `front_head`/`front_footer` 自动注入同源 `<link rel="stylesheet">` / `<script src="…" defer>`；主题不再存放或引用插件 CSS（已签名 `wasm-demo` 已删除残留 `assets/bangumi-wall.css` 与 header 引用），模板上下文契约保持 `front-1`/`admin-5` 不变。
- **扩展体系**：
  - L1 编译进二进制的模块：`smtp-mailer`、`aliyun-sms`、`qq-login`，默认全部禁用。SMTP/阿里云短信客户端为纯 Go 标准库实现；验证码渠道由模块声明的能力接口注册；QQ OAuth 的本地状态变更落在 POST+CSRF 二次确认页。
  - L2 Lua 沙箱：`gopher-lua`，独立 LState、白名单基础库、超时+指令预算、仅有 `blog.*` 宿主 API、拦截型 fail-close / 展示型 fail-open；示例在 `plugins/hello-world`。
  - L3 Wasm 沙箱：`wazero`，默认零能力、无 WASI、内存页/超时/并发/输入输出硬限额；能力逐项声明并由管理员授权子集，`http_fetch` 强制 HTTPS、授权主机、DNS 全部解析结果公网后优先 IPv4 再 IPv6、固定公网 IP 拨号、禁止重定向、单次请求 5s/响应≤256 KiB、失败写固定脱敏分类审计；非网络插件保持 50ms/200ms 单次预算，声明并获授权 `http_fetch` 的插件使用有界网络调用预算（默认 6s/上限 10s），`front_sidebar` 等网络展示钩子在 `/bangumi` 与首页侧栏均获匹配 dispatch deadline；`theme-renderer` 仅暴露 `render` 导出且文件摘要变更需重新确认。**随附示例**：`plugins/hello-world-wasm`、`plugins/hello-world-tinygo`、`plugins/hello-world-rust`（三种语言 SDK 构建的真实 Wasm 二进制，均已签名）；`web/themes/wasm-demo`（带 `renderer.wasm` 的前台主题渲染扩展示例，已签名）。源码与构建脚本在 `sdk/`，三个 hello-world 运行时输出均由 wazero 实际执行验证；已签名 `hello-world-wasm` 的真实 MySQL 后台 HTTP 上传/一键授权启用/卸载集成与 `wasm-demo` 渲染集成测试覆盖安装与签名链路。`bangumi-wall` 不再随仓库、发布包或 SDK 构建产物附带，内核保留的 `/bangumi` 兼容整页路由与 `plugin_page` 视图供管理员自行上传已签名包使用（默认主题不预载其 CSS）。接口、SDK 构建与签名规范见 `docs/PLUGINS.md`。
  - **供应链签名（二期）**：标准库 Ed25519 验证扩展包（`internal/signature`、`tools/signpack`）；签名覆盖包内除 `package.sig` 外全部普通文件（含插件 `assets/` 下的 CSS/JS），并绑定 `plugin|theme` 与 slug。内核内置两把官方发布公钥：`release-2026-ed25519.pub.pem`（key_id `899f5e64e440a6adbfe62b36b4f2afb0308e38d548a53b5df2c2710efb936124`，签三个 hello-world 插件）与 `release-2027-ed25519.pub.pem`（key_id `710c3b1220e0e11687814fa82437871addaf12bd4d8abc981c3f1aceccb165a9`，重签 `wasm-demo`），可用 `MYBLOG_TRUSTED_KEY_DIR` 叠加部署方公钥；私钥不进入仓库、二进制、数据库或日志。`require_signed_packages` 安全选项默认开启：L3 Wasm 插件与自带 `renderer.wasm` 的主题在上传、启用、启动加载/每次渲染时强制验签，篡改/未知密钥/缺签一律拒绝；启用插件自有 CSS/JS 自动注入前同样执行包签名门禁（默认要求有效签名；管理员显式关闭后允许未签名资源，但携带无效签名仍拒绝），且只读取激活插件的普通 `.css/.js` 文件。插件上传 zip 白名单允许 `.js` 静态资源，仍拒绝 `.html`/`.php` 等可执行类型；静态路由仅输出 `/plugins/<slug>/assets/`。详见 `docs/PLUGINS.md` §4.4。
- **审计**：所有非游客动作、认证成败、锁定/解锁、角色/口令变更、设置、主题/插件操作、验证码发送/核验、上传等写 `logs`；查询、导出、授权变更与运行时异常均留痕。

详细接口契约见 [插件开发文档](docs/PLUGINS.md)、[主题开发文档](docs/THEMES.md)、[部署运维](docs/DEPLOYMENT.md)；验收记录见 [等保与安全自查](docs/SECURITY-COMPLIANCE.md) 与 [迁移状态](docs/MIGRATION-STATUS.md)。

## 快速开始

要求：Go 1.27.5+；MySQL 5.7.44+（集成测试在本机 MySQL 5.7.38 协议兼容版本执行，见迁移状态）；无需 PHP、Composer 或 Node 运行时。

```sh
# 1. 依赖（仅白名单：mysql 驱动、x/crypto、goldmark、bluemonday、gopher-lua、wazero 及库自带传递依赖）
go mod download

# 2. 从模板创建本地 .env，填写数据库连接与目录（生产用最小权限 MySQL 账号；建议 chmod 600 .env）
cp .env.example .env
# 编辑 .env；也可用 ./myblog -env-file /etc/myblog/myblog.env 指定其他路径
# 解析规则及全部变量见 docs/DEPLOYMENT.md §1；系统环境变量优先于 .env，例如：
export MYBLOG_ADDR='127.0.0.1:8080'

# 3. 首次建管理员（默认仅 CLI：可在 .env 临时设置 MYBLOG_INIT_PASSWORD；仅当显式配置 MYBLOG_INSTALL_TOKEN 时才开放 /install 并须提交同一令牌；完成后删除口令/令牌）
MYBLOG_INIT_PASSWORD='请换成强口令' go run ./cmd/myblog -init-admin -username admin -nickname 站长

#    Web 初始化（可选）：在 .env/环境设置 MYBLOG_INSTALL_TOKEN（16-128 字节、合法 UTF-8、无控制字符）后重启，
#    访问 /install 并填写同一令牌；表单 POST 限 10 次/分钟，令牌缺失/不匹配 403 并写审计；未设置令牌时 /install 一律 404。

# 4. 启动（MySQL 会话默认共享；开发可设 MYBLOG_SESSION_STORE=memory）
go run ./cmd/myblog
```

首个请求自动幂等建表并仅补写缺失的默认选项，不覆盖已有 PHP 站配置。`-init-admin` 密码优先读 `MYBLOG_INIT_PASSWORD`（不进入进程参数），未设置时从标准输入读取。存量 PHP 结构升级显式运行：

```sh
go run ./cmd/myblog -upgrade-schema
```

它在命名锁内探测重复手机号（有重复即停止、绝不删号或改绑）、幂等补 `phone_identity` 生成列/唯一索引与 `logs.idx_created`，写 `schema_version=2` 与审计。普通启动只 `CREATE TABLE IF NOT EXISTS`，不会擅自 ALTER 存量库。

## 构建、测试与发布

```sh
# 静态单二进制（Windows 下可用 go build，Linux 发布目标需 GOOS=linux）
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o myblog ./cmd/myblog

# SDK 示例（可选，不参与运行时构建；详见 sdk/assemblyscript 与 sdk/tinygo/README.md）
cd sdk/assemblyscript && npm ci && npm run build && cd ../..
# Rust: cargo build --locked --manifest-path sdk/rust/Cargo.toml --target wasm32-unknown-unknown --release
# TinyGo: 见 sdk/tinygo/README.md 与 sdk/tinygo/build.ps1

# 签名工具（维护者离线使用；发布私钥必须保存在仓库与运行目录之外）
go run ./tools/signpack keygen -out-dir /secure/keys
go run ./tools/signpack sign -kind plugin -slug my-plugin -dir plugins/my-plugin -key /secure/keys/myblog-release.private.pem
go run ./tools/signpack verify -kind plugin -slug my-plugin -dir plugins/my-plugin

gofmt -l cmd internal tools sdk/tinygo  # 应无输出
go vet ./...
go test ./...                # 未设置 MYBLOG_TEST_DSN 时真实 MySQL 用例自动跳过

# 真实 MySQL 并发/集成测试（本机测试实例示例）
export MYBLOG_TEST_DSN='root:@tcp(127.0.0.1:3307)/myblog_test?parseTime=true&loc=Local&charset=utf8mb4'
CGO_ENABLED=1 go test -race ./...
```

`internal/config` 专项测试覆盖 `.env` 语法、引号/转义/注释、仅 `MYBLOG_*` 白名单、系统环境优先、显式空值、重复键、缺失文件可选/显式差异、异常文件原子拒绝、错误不回显值、`MYBLOG_INIT_PASSWORD`/`MYBLOG_INSTALL_TOKEN` 载入、`MYBLOG_SECRET_KEY` 校验与 `.env.example` 可解析。安全审计遗留修复另由 `internal/config/install_token_test.go`、`internal/app/install_gate_test.go`（令牌门禁/字段提取）、`proxy_trust_test.go`/`security_hardening_test.go`（可信代理/HTTPS 判定/CSRF 头回退/时序抹平）、`unit_test.go` 的 `TestClientIP1PanelContainerProxy`/`TestClientIPAndThrottleKey`（容器私网直连默认回退、显式可信 Docker 网段取真实 IP、多行标头/首跳校验/空白与非法回退、IPv4-mapped 归一、伪造标头拒绝）、`hardening_audit_test.go`（安全头与导出截断）、`reauth_coverage_test.go`（破坏性操作重验）与 `admin_csp_test.go`（严格 CSP、`vditorIconScript` 外部预载、`data-editor-config`、内联脚本拒绝）及 `admin_theme_style_test.go`（PHP 风格关键标记/暗色变量、后台模板仅同源外部脚本与无内联事件、密码弹窗与插件一键授权回归）覆盖。`internal/app` 的集成用例覆盖：基线表与安全默认值（含 `require_signed_packages=1`）、一次性安装锁、`/admin/...` 新后台真实 HTTP 登录/CSRF/角色 403/文章保存与统一消毒/CSP/外链白名单、旧 `/user/index.php?m=...` 返回 404、并发登录失败锁定（8 并发只触发一次锁定）、验证码 20 并发仅一次成功与错满作废、审计只增守卫与留存清理、Lua 示例 hook 和 fail-close（内联临时 Lua 夹具验证拦截型回调）；系统级评论关闭的选项默认值、全局/单篇关闭判定与清单维护、前台区域态与写入拦截、模板简洁标签与语言包键另由 `internal/app/comment_system_test.go` 覆盖；文章/评论/用户列表内联操作保留筛选/分页由 `internal/app/admin_return_test.go`（`return` 白名单/开放重定向/头部注入拒绝、模板隐藏域、真实 MySQL 重定向）覆盖；非内置插件卸载与导航拖拽排序由 `internal/app/admin_ui_test.go` 覆盖；二期新增真实管理员 HTTP 上传已签名 `hello-world-wasm`、验签展示、一键授权启用、卸载清理（目录与启用状态移除），未签名 Wasm 在强制模式被拒、显式关闭后放行但无效签名仍拒，以及签名 `wasm-demo` 主题渲染成功、篡改包文件后回退内建 goldmark 并写 `renderer.unconfirmed` 审计。`internal/wasm` 用真实 Wasm 二进制验证 wazero 调用、超时中断、16 MiB 默认内存限额、WASI 导入拒绝、渲染候选边界，以及三个 hello-world 产物（AssemblyScript/TinyGo/Rust）与 `wasm-demo` 渲染器实际执行（`internal/wasm/sdk_examples_test.go`）；另覆盖 `http_fetch` 授权插件慢于 50ms 的本地 TLS mock 请求、未授权门槛、网络超时审计、固定失败分类与双栈 IPv4 优先（`internal/wasm/runtime_test.go`），`internal/hook` 覆盖总线父 deadline 与 `DoOwned` 归属过滤；`internal/app/plugin_page_test.go` 无需 MySQL 用临时 `bangumi-wall` 夹具覆盖 `/bangumi` 兼容路由归属钩子过滤、输出消毒、默认主题 `plugin_page` 模板渲染/CSP、`wasm-demo` 缺视图回退默认主题、主题回退与 fail-open（不依赖随附插件）；`internal/app/plugin_assets_test.go` 覆盖启用插件 `assets/` CSS/JS 自动发现与 `front_head`/`front_footer` 注入（嵌套路径、稳定排序、隐藏/符号链接/非 CSS-JS/内置/缺失/未启用忽略）、默认签名门禁与 `require_signed_packages=0` 边界、静态路由 `/plugins/<slug>/assets/` 边界、上传 `.js` 白名单，以及随附四个已签名包验签与主题不再含 `bangumi-wall.css` 引用；`internal/signature` 验证内置/额外公钥加载、摘要、跨类型/跨 slug 重放、篡改、缺签、未知密钥、符号链接拒绝。`internal/upload`/`zip`/`hook`/`lua`/`mail`/`aliyun`/`markdown`/`render` 各有专项测试。后台默认主题另经模板渲染/CSP/PHP 风格回归测试（`admin_csp_test.go`、`admin_theme_style_test.go`）覆盖全部 17 个后台视图渲染、Vditor 外部图标预载与脚本加载约束、密码重验弹窗及插件一键授权标记；此前版本另用无头 Edge 完成过 Layui 控件转换、Vditor 初始化与正文保存回读、确认层、用户菜单及移动端布局视觉检查；M28–M30 安全审阅修复另由 `internal/app/security_hardening_fixes_test.go`、`internal/app/security_sandbox_fixes_test.go`、`internal/lua/slug_binding_test.go` 及更新后的 `internal/app/reauth_coverage_test.go`/`internal/app/unit_test.go` 覆盖（M29/M30 修复已通过 `go vet ./...`、`go test -count=1 ./...`，未设置 `MYBLOG_TEST_DSN` 时新增真实 MySQL 集成用例按既有逻辑跳过）。CI 配置在 `.github/workflows/ci.yml`。为消除 `-race` 插桩与并行包装测试的时序波动，集成用例在用例范围内把动态 Lua/Wasm 预算临时设为文档允许的公开上限（`internal/app` 集成环境及 `internal/lua` 功能用例）；非网络产品默认 50ms/200ms 与沙箱硬上限保持不变，授权 `http_fetch` 插件仅使用有界网络调用预算 6s（硬上限 10s）与单次 5s。

### 自动打包（全新安装包）

`.github/workflows/package.yml` 在 push `master`/`main`、tag `v*` 与 `workflow_dispatch` 触发（Ubuntu runner + Go 1.22.x）：

- 版本优先取 `v*` tag 去掉前缀 `v`，否则从源码版本常量解析（当前 `2.0.0`）；以 `CGO_ENABLED=0 -trimpath` 构建 `linux/amd64` 与 `windows/amd64` 静态二进制，并运行 Linux 二进制 `-version` 核对版本。
- 组装顶层目录 `My-Blog-Go-<version>/` 的 `My-Blog-Go-<version>-release.zip` 与 `My-Blog-Go-<version>-release.zip.sha256`（格式 `<sha256> *<文件名>`）；归档固定条目顺序、时间戳与权限位，工作流校验 ZIP 含全部必需资源且不含禁止路径。
- **包内仅含全新安装运行所需**：`bin/myblog-linux-amd64`、`bin/myblog-windows-amd64.exe`、`assets/`、`web/themes/default/`、`web/themes/admin-default/`、空 `uploads/` 与 `plugins/` 用户可写目录、`.env.example`、`README.md`、`LICENSE`。
- **不随包分发**：`legacy/`（归档的原 `PHP/` 源码、`migrations/` 基线 SQL、`scripts/php_lang_to_json.mjs`、`assets/langs/` PHP 语言包与未被 Go 引用的 PHP 后台资产）、`tools/`、`sdk/`、`docs/`、`.github/`、`cmd/`、`internal/` 源码、`go.mod`/`go.sum`、`plugins/` 示例包、`release/packages/`、`web/themes/wasm-demo/`；工作流同时将 `legacy`、`migrations`、`PHP`、`scripts` 列为禁止前缀。运行时由 `internal/schema` 内嵌 Go DDL 建表/升级，不读取归档 SQL；这些均非全新安装运行必需，示例插件/主题按需从仓库或 `release/packages/` 单独经后台上传。
- 所有触发均以 `actions/upload-artifact@v4` 上传 zip 与 `.sha256`；tag `refs/tags/v*` 额外由独立发布 job（仅该 job 授予 `contents: write`）用 `gh` CLI 创建或更新 GitHub Release 并上传/覆盖两份附件。

生产部署、HTTPS、备份、回滚与 1Panel 说明见 [DEPLOYMENT.md](docs/DEPLOYMENT.md)。

## 目录

```
cmd/myblog/            唯一运行时入口与维护命令
internal/config/       MYBLOG_* 环境与 .env 解析、启动配置
internal/app/          控制器、会话、认证、审计、L1 模块、主题运行时与模板上下文
internal/store/        参数绑定查询构造器、事务、命名锁、日志只增守卫
internal/schema/       基线表与幂等升级
internal/markdown/     goldmark 默认渲染器
internal/render/       渲染器注册表与 bluemonday 统一消毒出口
internal/hook/         进程内事件总线（归属/优先级/fail-close/fail-open）
internal/lua/          L2 Lua 沙箱
internal/wasm/         L3 Wasm 宿主、受控 http_fetch
internal/signature/    Ed25519 扩展包验签、内置/额外受信公钥
internal/upload/       图片解码/像素校验/内容哈希落盘
internal/zip/          zip 条白名单与安全原子替换
internal/mail/         SMTP 标准库客户端
internal/aliyun/       阿里云 RPC 签名客户端
web/themes/default/    默认前台主题（含 plugin_page 视图）
web/themes/admin-default/ 默认后台主题（PHP 风格复刻：admin.css / admin.js / admin-init.js，admin-5 契约）
web/themes/wasm-demo/  签名 Wasm 渲染扩展示例主题（plugin_page 回退默认主题；发布包不含）
assets/                本地第三方资源（layui/Vditor/KaTeX/highlight.js）与内核静态资源（PHP 专用语言包与后台资产已归档至 legacy/）
plugins/               L2/L3 运行时插件包（示例）；插件自有 CSS/JS 放 <slug>/assets/ 由内核注入前台；发布包仅保留空目录
sdk/                   AssemblyScript / TinyGo / Rust Wasm SDK、示例源码与构建脚本（发布包不含）
tools/signpack/        维护者离线 Ed25519 密钥/签名/验签工具（发布包不含）
.github/workflows/     ci.yml（测试/供应链扫描）与 package.yml（全新安装包）
.env.example           本地 .env 配置模板（真实 .env 不入库/不入包）
legacy/                归档的 PHP 迁移专用文件（原 PHP/、migrations/、scripts/、assets/langs 及 PHP 后台资产）；已加入 .gitignore，不入库/不入包
docs/                  部署、插件、主题、合规与迁移状态（发布包不含）
```

## 与 PHP 版的运行差异

- **不互通**：PHP 会话与 Go 会话不互通，切流后用户需重新登录；限流计数共用 `plugin_data` 的 `__core_throttle`，密码哈希/锁定/验证码/审计/AI 数据表结构一致。
- **不执行 PHP 主题/插件**：Go 版不加载 `.php` 模板/插件代码，第三方 PHP 主题/插件需按 `docs/THEMES.md`/`docs/PLUGINS.md` 移植；默认前后台主题已迁移为 `html/template`。原 `PHP/` 源码归档于 `legacy/` 专供审计与对照（已 `.gitignore`，不入库、不入包）。
- **安装器与配置**：PHP `install/` 不再被 Go 服务执行；Go 默认从工作目录 `.env`（或 `-env-file`）及系统环境变量读取数据库与运行目录。首位管理员默认只能由本机 CLI `-init-admin` 创建；Web `/install` 仅在显式配置 `MYBLOG_INSTALL_TOKEN`（16–128 字节、合法 UTF-8、不含控制字符；非法值启动失败且不回显）时开放，表单须提交同一令牌（`install_token` 字段，常量时间比较），POST 按 IP 限 10 次/分钟（超限 429），令牌缺失/不匹配返回 403 并写 `install.token_denied` 审计（仅记 reason，不记录令牌值）；未配置令牌或站点已初始化（锁文件或已有管理员）时 `/install` 一律 404。CLI 与 Web 均只创建首位管理员并写安装锁，完成后删除令牌并重启。真实 `.env` 属部署密钥文件，应与上传/数据库凭据一并受保护，不要放进 Web 根或提交到版本库。
- **QQ OAuth 回调**：为满足「状态变更仅 POST+CSRF」，`/qqlogin-callback` 的 GET 只校签并换取身份到一次性会话状态，随后同源自动提交 POST `/qqlogin/complete` 完成登录/绑定；QQ 开放平台登记的回调地址不变。绑定/解绑仍要求当前密码重验。
- **后台密码弹窗**：敏感表单带 `data-confirm-password`，由内核 `passwordConfirmDialog` 弹窗收集当前密码后追加 `current_password` 隐藏域再 POST；后端对改密、改联系方式、重置密码、导出日志、插件/主题上传与启用独立做服务端重验。
- **扩展签名**：默认只安装受内置官方公钥或部署方额外公钥验证通过的 L3 Wasm 插件/带渲染器主题，并在启用插件自有 CSS/JS 自动注入前校验包签名；自建发布者用 `tools/signpack` 生成自己的密钥对，把公钥 `.pub.pem` 放进 `MYBLOG_TRUSTED_KEY_DIR`（不要放私钥）。内置受信公钥为 `release-2026-ed25519.pub.pem`（`899f5e64e440a6adbfe62b36b4f2afb0308e38d548a53b5df2c2710efb936124`）与轮换新增的 `release-2027-ed25519.pub.pem`（`710c3b1220e0e11687814fa82437871addaf12bd4d8abc981c3f1aceccb165a9`）；官方随附示例包（`plugins/hello-world-wasm`、`hello-world-tinygo`、`hello-world-rust` 仍由 2026 密钥签名；`web/themes/wasm-demo` 已移除主题内 `bangumi-wall` 并以 2027 新密钥重签）均带 `package.sig`，可离线验签后直接上传。每个 L3 包仍须管理员逐项授权能力；签名解决完整性与发布者信任，不替代能力最小化。
- **后台路径不向后兼容**：v2.0.0 起后台仅提供 `/admin/...` 路径，不再解析 PHP 的 `user/index.php?m=...`，也不把旧书签/脚本重定向到新后台；自动化、监控或教程里的后台地址需改为新路径。前台文章/分类链接、数据库结构与会话/API 登录流程保持可用。

## 许可证

本项目采用 `MIT + NO CLAUDE License（MITNC-1.0）`，完整条款见根目录 `LICENSE`；第三方本地化 JS/CSS/字体仍保留其原始许可证，版本与来源登记在 `assets/vendor/README.md`。
