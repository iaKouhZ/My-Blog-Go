# 主题开发文档（Go 版）

Go 版主题是可审计的数据包：`theme.json` + 本地静态资源 + `html/template` 模板 + JSON 语言包；不执行任何 PHP。前台与后台共用同一套加载、发现、安全模式与回退机制，但模板目录形状与上下文契约分开：前台 `contract: front-1`，后台 `contract: admin-5`。默认实现是 `web/themes/default` 与 `web/themes/admin-default`，默认主题正文/标题/表单控件使用浏览器默认字体（代码保留等宽字体）；后台默认主题使用本地 Layui 2.13.8，并按归档于 `legacy/` 的原 PHP 后台资产（`admin.css`、`admin.js`）与 `user/views/layout.php` 各视图复刻为暖白宣纸配色与 `layui-layout-admin` 顶栏+浅色侧栏+内容区布局。

## 1. 包结构

```
<MYBLOG_THEME_DIR>/<dir>/
  theme.json             必需，元数据
  settings.json          可选，声明式设置清单
  external-media.json    可选，宿主图片声明（仅插件/主题静态文件读取，不执行代码）
  renderer.wasm          可选，theme-renderer（仅前台主题）
  templates/             html/template 文件
  assets/                主题自有 JS/CSS/图片/字体，经内核只读静态路径输出；插件自有 CSS/JS 不属于主题 assets
  langs/xx_XX.json       扁平 JSON 字符串表；zh_CN.json 可作中文基线
```

目录名 `^[a-z0-9_-]{1,64}$`，不识别隐藏/非法目录；主题自有静态资源只能放 `assets/`，不得写进内核 `assets/`；禁止运行时 CDN（外链图片例外，见 §6）。

### 1.1 `theme.json`

```json
{
  "slug": "default",
  "name": "My Blog Default",
  "version": "1.0.0",
  "type": "front",
  "contract": "front-1",
  "renderer": "default",
  "client_render": false
}
```

- `slug` 必须与目录名一致（上传时强制）；`version` 非空；`type` 仅 `front` 或 `admin`；`contract` 标识模板上下文契约版本（内核当前 `front-1` / `admin-5`，不兼容版本应在启用前拒绝；上传校验检查类型、slug 与后台组件完整，后台主题还须遵守 §8 的严格 CSP，不得依赖内联可执行脚本）。
- `renderer` 为空或 `default` 使用 goldmark；非默认值声明自带 `renderer.wasm`，详情 §7。
- `client_render: true` 仅保留给显式声明的纯客户端渲染主题：启用页/列表显示 SEO 与存储型 XSS 风险提示，内核只输出转义后的原始 Markdown（`<pre class="raw-markdown">`），CSP 与外链白名单不放宽；默认主题永不使用。

### 1.2 安装、删除与上传

- 后台「模板」列出全部 front/admin 主题；启用、上传、模板设置均要求 `manage_themes`、CSRF 与当前密码重验（`data-confirm-password` 弹窗）。启用写入 `active_theme`（前台）或 `active_admin_theme`（后台）。主题卡片启用表单不再要求手动勾选确认框：`img_confirm=1` 以隐藏域提交，外链图片主机 `img_hosts_text` 默认预填主题声明主机（管理员仍可改为声明子集），未启用按钮文案为“一键授权并启用”，当前启用主题需重新确认时为“重新确认”；服务端仍校验 `img_confirm=1`、`img_token`、声明主机子集与 `renderer.wasm` 包验签，不降低既有授权检查。上传标签以 MB 展示大小上限（`uploadLimitMB`，如 `10 MB`）；`admin-4` 起移除历史 `uploadLimit` 字节字段。
- 上传 zip 仅管理员、≤10 MiB，条目扩展白名单（JSON/Wasm/Markdown/文本/HTML/CSS/JS/图片/字体/映射，以及签名清单 `.sig`），拒绝路径穿越、反斜杠、绝对路径、隐藏文件、符号链接/特殊类型、重复条目、压缩炸弹、超限；必须含 `theme.json`，自动扁平化单层包裹目录。校验失败清理临时目录；`zip.SwapIn` 替换旧目录并自动回滚失败；临时/备份目录以 `.tmp-*/.bak-*` 生成且最终清理。含 `renderer.wasm` 的前台主题另须通过 PLUGINS §4.4 包验签（默认强制；关闭仅签名开关后未签名可过，但携带的无效签名仍拒绝）。
- 默认 `default`/`admin-default` 与当前启用主题不可删；当前启用主题不可覆盖更新，先切换；更新包须保持清单 `name` 一致（防同名异主题覆盖）。
- 上传/启用/删除/设置/渲染回退/渲染器未确认均写 `template` 审计。启用后台主题时先运行 §8 静态完整性校验，缺失即拒绝。

## 2. 渲染流程与安全边界

1. 前台控制器只把数据库 Markdown 原文放进上下文 `post.content`（或经 `renderContent`）；渲染结果绝不落库。
2. `renderContent(source)` 每次绑定当前请求的消毒器与外链策略：goldmark（或已批准的 `renderer.wasm`）生成候选 HTML → `render.Registry.RenderSafe` 强制 `Sanitizer.Sanitize`（bluemonday 严格标签/属性白名单、危险标签整段删除、未知标签解包、`href/src` 协议复检）→ 外链图片回调只使用内核 `extImgTag`（当前授权主机并集）→ 未授权外链图降级为转义 `alt` 文本（空 alt 删除）→ 追加到主题模板。`bluemonday` 与渲染器注册表没有任何未消毒直出 API。
3. `doAction "post_content"` 过滤器运行在已消毒 HTML 上；内核 L1 可信输出保持，L2/L3 输出由适配器再次消毒。模板不得绕过 `renderContent` 自行把原文标成安全 HTML。
4. 文章页/独立页面响应头 `Content-Security-Policy`：`default-src 'self'; img-src 'self' data: [https://授权主机…]; style-src 'self'; script-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'`。主题不能放宽其它指令；唯一放宽项由同一份 `ExternalMedia` 白名单并集生成。模板 `extImg` 仅对命中主机输出 `<img ... referrerpolicy="no-referrer" loading="lazy" decoding="async">`，否则为空串，模板须降级。
5. 内核统一响应头 `X-Content-Type-Options: nosniff`、`X-Frame-Options: SAMEORIGIN`、`Referrer-Policy: strict-origin-when-cross-origin` 与 no-store 动态页缓存策略。所有经 `renderAdmin` 渲染的后台页面另输出严格 CSP（见 §8），模板不得依赖内联可执行脚本。`html/template` 自动转义所有值；仅明确信任的 `csrfField`、`passwordConfirmDialog`、`renderContent`、`extImg`、`doAction` 结果等以内核生成的 `template.HTML` 输出；`<script>` 内 JSON 必须用 `jsonScript`（HEX 转义 `<>&'"`，结构引号保持合法 JSON）。

## 3. 默认解析器行为

- goldmark 启用 GFM 表格、删除线、硬换行；禁用原始 HTML（原文 HTML 被省略注释/经消毒后不输出）、Linkify、TaskList、Unsafe。支持缩进代码、围栏代码、Setext/ATX 标题、嵌套列表、链接/图片安全 URL、粗体/斜体/删除线。
- **Callout**：`> [!type]`，13 类规范类型 `note/abstract/info/todo/tip/success/question/warning/failure/danger/bug/example/quote` 及别名 `summary/tldr/hint/important/check/done/help/faq/caution/attention/fail/missing/error/cite`；未知类型降级 `note`；`+/-` 折叠标记识别丢弃；自定义标题走行内解析；标题缺省经主题 `theme.callout.<type>` 本地化回退中文；标题-only 不输出空 `.callout-content`；支持嵌套、空行延续及正文里的代码/公式/表格。输出 `div.callout.callout-<type> > div.callout-title + div.callout-content`。
- **公式**：块 `$$...$$` → `<div class="tex-block">原始 TeX 转义</div>`，可跨行；行内未转义 `$...$` → `<span class="tex-inline">TeX</span>`，`\$` 在公式内保留为 TeX，代码内 `$` 不解析，未闭合公式降级普通文本。数学只做占位保护，浏览器端用主题本地 KaTeX 渲染（`themes/default/assets/js/render.js`）。表格/公式竖线在切分前保护，`\|` 普通文字还原字面 `|`，公式内保留 TeX。
- **表格**：`<div class="table-wrap"><table><thead>…</thead><tbody>…</tbody></table></div>`；主题 CSS 应给 `.table-wrap` 横向滚动、`.tex-block` 横向滚动并对 `.tex-inline` 设置合理溢出。
- 另有单个 SrcFunc 注册表接口：`internal/render.Renderer.Render(ctx,source)`；命名渲染器缺失/报错/panic 回退默认并触发 `OnFallback` 审计；默认渲染器自身失败仍不输出未消毒内容。

## 4. 语言包与解析链

- `langs/<xx_XX>.json` 为 `map[string]string` 扁平键，如 `theme.common.read_more`；`_name` 是语言显示名、`_locale` 是 BCP47（只允许字母连字符）。语言码白名单 `^[a-z]{2}_[A-Z]{2}$`。
- 前台解析：Cookie `cb_theme_lang`（手动切换，HttpOnly/SameSite=Lax/HTTPS Secure，一年）→ `Accept-Language` 按 q 降序精确/同语族匹配 → `admin_locale`（若主题有同码包）→ `zh_CN`。当前语言包 → 主题 `zh_CN.json` 基线 → 模板/调用缺省 → 原键。`msg_format` 仅 `%s` 顺序替换、`%%` 为 `%`。
- 后台语言：后台主题 `langs` 目录（默认 `admin-default/langs/zh_CN.json` 与 `en_US.json`），按 `options.admin_locale` 选择；当前包缺键回退 `zh_CN`。`adminT key [args] [fallback]` 供模板使用；新增迁移提示使用 `adminMsg` 内置兜底避免漏键裸露。
- `themeT key [args...] [fallback]`：无 args 时最后字符串视为 fallback；args 可用 `(list a b)`；占位不足保留 `%s`。`themeDate` 默认中文格式；完整多语言日期按主题 `theme.common.date_format`（当前默认模板实现用固定中文格式，扩展可读取语言包该键后自行格式化）。

## 5. 前台模板契约（front-1）

模板放 `templates/`（全部 `.html` 一起解析，函数按请求绑定）。缺失请求的 `<view>.html` 回退 `index.html`；局部用 `{{define "header"}}` 等并在页面调用 `{{template "footer" .}}`。默认主题 `index/archive/search/single/page/404/login/register/forgot.html` 与局部 `header/sidebar/footer.html`。

### 5.1 公共上下文

所有页面先注入，显式同名键不被覆盖：

| 键 | 类型/说明 |
|---|---|
| `site` | map：`name,motto,description,author,currentYear`；`author` 为 `*User` 或 nil |
| `pageType,title,pageTitle` | 页面类型、原标题、含站点名后缀的 `<title>` |
| `currentUser,loggedIn,isAdmin` | `*User` 字段 `ID,Username,Nickname,Email,Phone,Avatar,Signature,Role,Status,IsBanned,IsDeleted,PasswordChangedAt,LoginFail,LockedUntil,CreatedAt`；或 nil/false |
| `csrfToken,flash` | token 字符串；`flash` 为 `[]Flash{Type,Text}`（一次性拉取清空） |
| `locale,langCode,availableLangs,theme` | BCP47、语言码、`map[code]name`、`theme.slug/clientRender` |
| `registerDisabled,rewriteEnabled` | bool |
| `navItems` | `[]map{title,url,children:[{title,url}]}` 一层导航 |
| `navPages` | `[]map{id,title,slug}` 已发布且后台勾选侧栏的独立页面 |
| `navCategories` | `[]map{id,name,slug,count}` |
| `canonicalPath` | 安全的当前请求 URI，用于语言切换回跳 |

页面额外键：

| 视图 | 额外键 |
|---|---|
| `index` | `posts []*Post`、`page,totalPages,total`、`route="home"`、`routeParams map` |
| `archive` | 同上；`route=category/author`、`routeParams{slug}`/`{id}`、`subject` 为 `*Category` 或 `*User` |
| `search` | `posts,page,totalPages,total,kw,route="search",routeParams{q}` |
| `single` | `post *Post`（必有 Author、Category 可 nil）、`comments []*Comment`、`commentThreads []commentThread{Comment,Children}`、`commentTotal,commentPage,commentTotalPages`、`editCommentId uint64`、`commentArea map[list,form,actions]bool`、`postUrl`；`Post` 含 `ID,AuthorID,Title,Slug,Content,Excerpt,CategoryID,Cover,Status,IsPage,IsTop,Views,CreatedAt,UpdatedAt,Author,Category`；`Comment` 含 `ID,PostID,UserID,ParentID,Content,Status,CreatedAt,Author` |
| `page` | `post *Post` |
| `login` | `error,account` |
| `register` | `error,old map[username,nickname,email,phone],emailEnabled,smsEnabled` |
| `forgot` | `error,info,account,emailEnabled,smsEnabled` |
| `plugin_page` | 插件兼容整页视图（如 `/bangumi`，需管理员自行上传已签名 `bangumi-wall` 插件包；该插件不再随附；主题不再存放插件 CSS/JS，插件自有样式由内核从启用插件 `assets/` 注入 `front_head`）：`pluginHtml`（内核消毒后的安全 `template.HTML`）、`pluginTitle`（插件配置标题/清单名，自动转义）、`pluginSlug`（归属插件 slug）；模板用 `{{template "header" .}}`/`{{template "footer" .}}` 保持前台 header/sidebar/footer 风格。钩子失败或空输出时 `pluginHtml` 为空，模板展示不可用提示（fail-open） |
| `404` | 仅公共键 |

上下文键使用可导出的字段名访问（如 `{{.post.Title}}`、`{{.loggedIn}}`）；`site/nav/…` map 使用小写键（如 `{{.site.name}}`）。模板函数见 §5.2；不要在模板中查询数据库、执行脚本或拼接站内路径。前台 `plugin_page` 缺少视图文件时：自定义主题自动回退默认主题的 `plugin_page`（不静默退成 `index`），默认主题也缺失则统一 500；默认前台主题内置 `templates/plugin_page.html`，已签名的 `wasm-demo` 未内置该视图并依赖上述回退，模板须保持无内联脚本/事件以兼容 `script-src 'self'` CSP。`plugin_page` 上下文带 `pluginSlug`，默认主题 `templates/sidebar.html` 据此在插件整页抑制通用 `{{doAction "front_sidebar"}}`，避免与页面主体的归属钩子重复触发或混入其它插件输出；普通前台页面（含首页）侧栏行为不变。

### 5.2 前台模板函数

| 函数 | 说明 |
|---|---|
| `url "name" (dict "k" v ...)` | 唯一站内链接生成器：`home(page) post(slug,id,comment_page,edit_comment) page(slug,id) category(slug,page) author(id,page) search(q,page) login/register/forgot/logout/comment_save/comment_update/comment_delete/verify_send/lang_switch(code,redirect)/custom(path)`；兼容模式输出 `/index.php?r=…`，`name="admin"` 输出后台入口 |
| `adminURL m` / `adminBase` | 现代后台路径生成器：`adminURL "post/list"` → `/admin/post/list`；兼容模板旧参数写法 `adminURL "post/edit&id=1"` 解析为 `/admin/post/edit?id=1`（仅模板辅助，不解析旧 PHP 路由）。`adminBase` 为 `/admin`；GET 筛选表单 action 直接使用具体 `adminURL`，不再用 hidden `m` |
| `asset path` / `themeAsset path` / `uploadURL path` | 带文件 mtime `?v=` 的本地资源 / 当前主题 `assets/` / 上传相对路径；`uploadURL` 不作访问控制，模板应只处理已验证路径 |
| `themeT key [args] [fallback]` / `themeDate time` | 前台 i18n / 日期 |
| `excerptOf markdown` / `nl2br text` | 纯文本摘要 / 先转义再把换行转 `<br>` 的安全 HTML |
| `renderContent source` | 唯一正文输出：默认或主题 Wasm 渲染→统一消毒→外链策略 |
| `extImg url alt` | 受信外链图片标签或空串 |
| `avatarURL avatar` / `uploadURL` | 头像回退本地默认图；`avatarURL` 拒绝带 scheme/`//`/`..` 的路径 |
| `siteAuthor`, `navItems`, `navPages`, `navCategories` | 按请求缓存的主题公共数据 |
| `paginate page totalPages route params` | 生成分页 HTML（`post` 用 `comment_page` 并附 `#comments`）；返回安全 HTML |
| `copyrightLine`, `themeSetting(key,default)`, `icpNumber`, `gonganNumber`, `gonganCode` | 版权/备案；`theme_settings_<theme>` JSON |
| `csrfField` / `csrfToken` | 隐藏域（安全 HTML）/ 原 token；**每个 POST 表单必须包含 `{{csrfField}}`** |
| `jsonScript value` | `<script>` 内 JSON HEX 转义安全 JS |
| `doAction event args...` | 动作钩子输出（安全 HTML，经防漏过滤）；`{{doAction "front_head"}}`/`{{doAction "front_footer"}}` 另由内核追加启用插件自有 `assets/` 的 CSS `<link rel="stylesheet">` 与 JS `<script src="…" defer>`（同源 `/plugins/<slug>/assets/…`，每动作注入一次，不新增上下文键、不放宽 CSP） |
| `applyFilters event value args...` | 过滤器链；仅高级主题使用；返回未转义数据须由模板自动转义 |
| `hasCap cap` / `isAdmin` | 当前身份能力点/bool（仅展示便利，服务端始终复核） |
| `list`, `dict`, `add`, `seq`, `join`, `printf` | 模板构造工具；`join []string sep` |
| `adminT`, `adminSecurityHead`, `adminSecurityFoot`, `passwordConfirmDialog`, `maskEmail`, `maskPhone`, `statusLabel`, `formatDateTime` 等后台函数 | 后台模板/内核组件使用；前台主题不应依赖 |

### 5.3 `settings.json` 与主题设置

```json
{
  "first_letter": {"label": "文章首字下沉", "type": "checkbox", "hint": "…", "default": "1"},
  "icp_number": {"label": "ICP 备案号", "type": "text", "maxlength": 64, "default": ""},
  "layout": {"label": "布局", "type": "select", "options": {"wide": "宽屏", "narrow": "窄屏"}, "default": "wide"},
  "notice": {"label": "公告", "type": "textarea", "maxlength": 500, "default": ""}
}
```

`settings.json` 是声明式 JSON（替代 PHP 可执行 `settings.php`）。键 `^[a-z0-9_]{1,64}$`，类型仅 `text/textarea/checkbox/select`；label≤100、hint≤255、default≤500、maxlength 1–500、select 选项值 `^[a-z0-9_]{1,64}$` 且非空；非法条目丢弃。后台按清单读取输入校验器保存 `options.theme_settings_<dir>` JSON；模板用 `themeSetting` 读取。默认主题清单在 `web/themes/default/settings.json`。

## 6. 外链媒体清单

`<theme>/external-media.json` 只接受 `{"img_hosts":["i0.example.com","*.cdn.example.com"]}`，主机规范化规则同后台安全设置（小写、无端口/路径/userinfo、非 IP/localhost、最多 32 条，支持 `*.`）；文件不存在视为有效空声明，文件过大/非普通文件/非法条目使整份声明无效。生效条件：前台当前启用主题 + 管理员启用该主题时通过 `img_token` 确认（HMAC 绑定会话密钥、slug、声明摘要与声明主机；确认标记 `img_confirm=1` 以隐藏域随一键启用/重新确认表单提交，`img_hosts_text` 默认预填声明主机）→ 保存授权子集 `plugin_<id>_img_hosts`（或长 slug 哈希键）与摘要快照 `img_approval_theme_<hash>`。安全设置可只填写声明主机子集修改，管理页同时展示站点级 `img_ext_hosts` 和各启用扩展确认状态；站点级与启用扩展已确认子集取并集写入 CSP 与 `extImgTag`。清空某扩展授权不回退默认；主题切换/清单变化使旧授权不再生效，需重新确认；审计带前后主机集合，逐项保存失败给部分保存提示。

## 7. theme-renderer（可选 Wasm 解析扩展）

`theme.json` 的 `"renderer":"rname"` + `renderer.wasm`：启用主题时记录文件 SHA-256（`theme_renderer_approval_<theme>`）；每次正文渲染核对**二进制摘要 + 主题包 Ed25519 签名**（`require_signed_packages=1` 时两者都必须有效；关闭开关仍拒绝携带无效签名的包），未确认/变化/验签失败则不注册并写 `template.renderer.unconfirmed`，之后 `RenderSafe` 回退 goldmark 并写 `template.renderer.fallback`。已确认且验签通过时按 [PLUGINS.md](PLUGINS.md) §4.5 创建 `wasm.NewThemeRenderer`，导出 `render`、输入 `{source,ctx}` JSON、输出候选 HTML，单次 200ms 上限、16 MiB 默认内存、零网络/存储授权。无论成功失败，最终输出必被统一消毒 + 外链策略处理。替换 `renderer.wasm`、修改主题包任意文件、改变 `theme.json`、换 slug 或切换到别的主題后必须重新启用确认/重新签名。完整示例 `web/themes/wasm-demo`（含签名与渲染器构建源码说明）见 PLUGINS §4.5；普通不带 `renderer.wasm` 的模板主题不受签名强制。**插件资产边界**：主题包只承载主题自有资源；插件 CSS/JS 必须放在 `<PluginDir>/<slug>/assets/`，由内核按启用插件注入 `front_head`/`front_footer` 并执行插件包签名门禁（见 PLUGINS §4.4），主题不得代为存放或引用插件 CSS/JS。`web/themes/wasm-demo` 已删除残留的 `assets/bangumi-wall.css` 与 header 引用，并以 `release-2027-ed25519.pub.pem`（key_id `710c3b1220e0e11687814fa82437871addaf12bd4d8abc981c3f1aceccb165a9`）新公钥重签；`release-2026` 公钥继续校验三个 hello-world 插件。

## 8. 后台主题契约（admin-5）与安全组件

后台模板目录：

```
templates/layout.html      定义 {{define "layout"}} 外壳并包含 {{template "content" .}}
templates/components/*.html 可选局部组件定义
templates/pages/<view>.html 每个后台视图定义 {{define "content"}}...{{end}}
```

内置页面视图名（`admin-5` 契约）：`dashboard, post_list, post_edit, comment_list, category_list, user_list, user_edit, setting_site, setting_security, setting_nav, theme_list, theme_setting, plugin_list, plugin_page, log_list, profile, profile_password`。内核按 `renderAdmin(title, view, data)` 合并上下文；页面缺任一文件/模板解析错/执行错 → 自动回退 `admin-default` 并写 `template.render.failed`，默认后台也失败才输出统一 500。`admin-5` 在 `admin-4` 基础上新增系统级评论关闭：`post_edit` 的 `form.comments_closed`（checkbox `name="comments_closed" value="1"` 关闭单篇评论，持久化到 `options.comment_closed_posts` JSON 数字数组）与 `setting_site` 的 `opts.comments_closed`（全站关闭评论开关 `name="comments_closed" value="1"`，持久化到 `options.comments_closed`，默认 `0`）；内核在服务端拦截评论新增/修改/删除，前台仅隐藏评论表单与操作入口并保留已有评论列表只读展示。`admin-4` 在 `admin-3` 基础上清理上下文契约：`theme_list`/`plugin_list` 移除历史 `uploadLimit` 字节字段（仅保留 `uploadLimitMB`），`post_edit` Vditor 配置移除冗余 `value` 键；`admin-3`（v2.0.0）在 `admin-2` 基础上重建默认 Layui 界面：分组菜单图标/活跃态、`/admin/...` 路径、`adminTheme` 与前台主题分离修复后台脚本/Vditor 加载、密码弹窗走后台文案兜底；默认主题现按 PHP 版视觉风格复刻——`admin.css` 采用 `#F7F4ED/#F0EDE5/#FBFAF6/#E0DBD0` 暖白宣纸变量与主色 `#4A7C7E`、浏览器默认字体（`font-family: initial` 覆写 Layui 默认字体栈，代码保留等宽字体）、`layui-layout-admin` 顶栏+浅色侧栏+内容区骨架、侧栏品牌/分组导航/底部明暗切换（`html.darkmode` 暗色变量，localStorage 键 `cb-darkmode`，与 `prefers-color-scheme` 联动）、顶栏用户下拉（个人资料/修改密码/访问站点/退出登录）、卡片/表格/表单/筛选栏/分页/徽章/按钮/密码弹层/移动端抽屉；头内暗色预应用由同源外部 `assets/admin-init.js`（`themeAsset` 引用）完成，不引入内联脚本。全部 17 个页面模板保持既有 Go 上下文字段、CSRF、`data-confirm-password` 表单、Vditor 编辑与封面上传、日志筛选/导出、导航管理及插件/主题操作；原 `admin-1/2` 模板如引用旧路径/旧 DOM 约定应迁移并重新验证。

公共上下文：`site`（map name）、`currentUser *User`、`loggedIn,isAdmin`、`csrfToken`、`flash []Flash`、`menuItems []map{m,name,active,icon,group}`、`menuGroups []map{name,items}`（按 `工作台/内容/系统/设置` 分组且按能力点过滤，`个人资料` 归账户不占侧栏）、`currentM`（已解析的 `/admin/...` 动作名，例如 `post/list`）、`title`、`pageTitle`（`页面标题 · 站点名`）、`locale`。视图 data 使用导出字段：

- `dashboard`: `stats map[string]int64{posts,published,comments,pendingComments,users,pendingPosts}`、`recentLogs []*LogEntry`（仅 admin+view_logs）。
- `post_list`: `posts []*Post`（Author/Category 附加）、`status,type,page,totalPages,total`；内联 POST 表单携带隐藏 `return`（`post/list?status=…&type=…&page=…`），服务端按白名单校验后跳转，缺失/非法回退旧目标。
- `post_edit`: `form map{id,title,slug,content,excerpt,category_id,cover,status,is_page,comments_closed}`、`post *Post`或 nil、`categories []*Category`、`postAudit,inNav,submitted`、`revision,saveError`；`comments_closed` 为 `bool`，文章编辑页以 checkbox `name="comments_closed" value="1"`（文案“关闭评论”）回显并在校验失败重渲染时保留提交值；注入 `post_edit_fields(post)`。
- `comment_list`: `comments []*Comment`（Author、PostTitle/PostSlug）、`status,page,totalPages,total`、`fAuthor,fPostId,fFrom,fTo`；内联 POST 表单携带隐藏 `return`（`comment/list?status=…&author=…&post_id=…&from=…&to=…&page=…`），服务端白名单校验后跳转。
- `category_list`: `categories []*Category`（Count）、`editForm map{id,name,slug,description,sort}`。
- `user_list`: `users []*User`、`page,totalPages,total,rootId`（内联解锁/封禁/解封/注销/恢复 POST 表单携带隐藏 `return` 保留分页）；`user_edit`: `user *User`或 nil、`form map{id,username,nickname,email,phone,role,status}`、`isRoot`。
- `setting_site`: `langList map[code]name`、`opts map[string]string`（由内核 `adminSettingOpts` 显式白名单构造，仅含安全站点/安全约定键：`site_name/site_motto/site_description/site_keywords/posts_per_page/timezone/admin_locale/post_audit/comment_audit/comments_closed/rewrite_enabled/register_disabled/login_max_fail/login_lock_minutes/session_timeout_minutes/log_retention_days/pwd_expire_days/pwd_history_count/pwd_expire_enabled/ip_header_enabled/ip_header_name/debug/require_signed_packages`，绝不透传 `plugin_*` 或已解密插件密钥；`comments_closed` 为全站关闭评论开关 `name="comments_closed" value="1"`，默认 `0`）；`setting_security`: `mediaApproval map[kind]map[id]imgApprovalInfo`、`opts`（同一 `adminSettingOpts` 白名单，含 `require_signed_packages`，默认 `1`）、`configuredHosts`、`configuredHostsText`、`trustedKeys []string`（内置+额外受信 Ed25519 公钥 key_id，完整 64 位 SHA-256 hex，只读）；`imgApprovalInfo` 导出 `Valid,Digest,Token,Declared,Selected,Approved`（前端主题为 `Hosts,Selected,Digest,Token,Approved`）；`setting_nav`: `rows []navFlatRow{Index,Title,URL,Parent}`、`total`（隐藏域 `nav_order` 提交行号序列；仅 `Parent=-1` 顶级行渲染拖拽手柄，子行随所属顶级行移动，服务端整型白名单校验并忽略非法/越界/重复、缺失行号按原序补齐）。
- `theme_list`: `themes []themeListing{Dir,Name,Version,Type,Renderer,ClientRender}`、`mediaApproval map[dir]imgApprovalInfo`、`active,activeAdmin,uploadLimitMB`（MB 数值用于模板展示，如 `10` 渲染为 `10 MB`；`admin-4` 起不再提供历史 `uploadLimit` 字节字段）；`theme_setting`: `dir,name,schema []themeSettingField{Key,Label,Type,Hint,Default,MaxLength,Options[]{Value,Label}}`、`settings`、`values`。
- `plugin_list`: `plugins []pluginListing{Slug,Name,Description,Version,Author,Runtime(L1/L2/L3),Builtin,Active,HasSettings}`（动态插件声明 `default_options` 时 `HasSettings=true`；模板对非内置插件启用/禁用状态均渲染带 `data-confirm-password` 的卸载表单，L1 内置模块仅可启用/禁用、不渲染卸载）、`mediaApproval map[slug]imgApprovalInfo`、`wasmGrants map[slug]wasmGrantInfo`、`signatures map[slug]packageSignatureState{Required,Present,Valid,KeyID,Reason}`、`signatureRequired bool`、`orphans []string`、`uploadLimitMB`；`plugin_page`: `contentHtml`（内核 L1 页面或内核按 `default_options` 白名单生成的动态键值表单，已转义/受控，绝不由插件直出后台 HTML）与 `slug`；`wasmGrantInfo` 导出 `Valid,Digest,Token,Declared,Selected,Approved`（`Grant{Storage,Clock,HTTPFetch,ExtMedia}`）。管理员安全设置字段 `require_signed_packages`（checkbox value `1`，显式勾选才提交）；插件启用表单可选 `cap_clock`。默认后台主题按 PHP 版风格采用 Layui 表单组件、开关、表格、浅色侧栏/移动端抽屉、状态徽章、暖白宣纸配色与 Layui layer 确认/轻提示；服务端权限、CSRF、密码重验不依赖前端装饰，关键字段名继续兼容。
- `log_list`: `logs []*LogEntry{ID,UserID,Role,Category,Action,Result,Detail,IP,UA,CreatedAt}`、`page,totalPages,total`、`categories []string`、`fCategory,fResult,fKeyword,fFrom,fTo`。
- `profile`: `user *User`、`emailEnabled,smsEnabled`；`profile_password`: `expired bool`。

**内核强制安全组件**（模板函数输出 `template.HTML`，服务端独立校验永不以隐藏按钮代替）：

| 调用 | 用途 |
|---|---|
| `{{adminSecurityHead}}` | 输出带 CSRF token 的 `<meta name="csrf-token">` 及内核安全标记 |
| `{{csrfField}}` | CSRF 隐藏域；每个 `<form method="post">` 必须至少调用一次，缺失的后台主题/页面拒绝启用 |
| `{{passwordConfirmDialog}}` | 内核密码重验模态框（固定 ID/数据属性，含自身 CSRF 域与 Layui 风格 `layui-input`/按钮）；标题/提示使用后台 `adminMsg` 兜底，不再调用 `themeT` 污染 `activeTheme`；`assets/admin.js` 拦截 `data-confirm-password` 表单，先同步 Vditor 正文再追加隐藏 `current_password` 提交，不在页面静态输出密码 |
| `{{adminSecurityFoot}}` | 加载当前后台主题 `assets/admin.js`（使用独立 `adminTheme` 状态，不被前台 `activeTheme` 覆盖；表单渲染、Layui layer 确认/提示、明暗切换、上传、Vditor 初始化均本地）；默认后台由本地 `assets/vendor/layui/layui.js` + `css/layui.css` 驱动，无 CDN；`<head>` 内另经 `themeAsset "admin-init.js"` 加载同源外部暗色预应用脚本（读取 `cb-darkmode`，避免亮色闪屏） |

启用/上传后台主题前的静态校验：`templates/layout.html` 必须同时调用上述四个函数；`templates/pages/*.html` 非空；任何含 `<form method="post">` 的页面必须含 `csrfField`；任何模板/组件不得含内联可执行脚本（无 `src` 的 `<script>`，`application/json`/`application/ld+json`/`text/template`/`text/plain` 数据块除外）或 `on*=` 内联事件属性。缺任一项即拒绝启用/上传并写审计；每次渲染默认后台主题也重新校验，避免磁盘被篡改后绕过。

**后台页面严格 CSP 与模板约束**：`renderAdmin` 正常输出响应前统一设置 `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'; object-src 'none'`。`script-src 'self'` 明确不含 `unsafe-inline`，因此后台模板不得依赖内联可执行脚本：交互逻辑统一写入当前后台主题 `assets/admin.js`（由 `adminSecurityFoot` 加载），暗色预应用写入同源外部 `assets/admin-init.js`（`themeAsset` 引用），页面配置数据经 `data-*` 属性传递并由脚本读取；`style-src 'self' 'unsafe-inline'` 仅用于兼容 Layui/Vditor 运行时注入的内联样式，`connect-src 'self'` 限制同源上传/AJAX，`img-src` 允许 `data:` 与 `https:` 预览，`form-action 'self'` 限制表单提交目标。默认后台 `post_edit.html` 把 Vditor 配置（`cdn/lang/icon/emojiPath/previewPath/uploadUrl/csrf/failed`）经 `jsonScript` 编码在 `#vditor[data-editor-config]` 属性中，`admin.js` 读取属性并 `JSON.parse` 后写入 `window.CB_EDITOR`，再以 `icon: cfg.icon || "ant"` 等原有参数初始化 Vditor（上传地址、CSRF 字段、渲染配置行为不变）。**CSP 下 Vditor 图标预载**：Vditor `index.min.js` 在图标未预载时会同步 XHR 读取 `dist/js/icons/ant.js` 并创建内联 `script.text` 注入（被 `script-src 'self'` 拦截，且把脚本写入 `id=vditorIconScript` 后使后续加载短路，导致工具栏 SVG symbol 缺失）；`post_edit.html` 因此在 `index.min.js` 之前以同源外部脚本 `<script id="vditorIconScript" src="{{asset "vendor/vditor/dist/js/icons/ant.js"}}"></script>` 预载本地 `ant.js`，Vditor 的加载器检测到 `vditorIconScript` 已存在即跳过 XHR/内联注入并正常使用 SVG symbol；i18n、Lute、KaTeX 仍全部通过本地外部脚本加载，CSP 不放宽为 `unsafe-inline`。契约版本评估：PHP 风格复刻与 Vditor 图标预载当时未新增或修改后台上下文键、模板函数与安全组件，模板目录结构、`renderAdmin` 数据契约与 `theme.json` 均不变，故契约保持 `admin-3`；后续上下文清理见 §10 的 `admin-4`/`admin-5` 说明。上述 CSP 与禁止内联脚本属于内核响应头与模板编写约束，已在文档与测试中同步。

**登录页/初始化页不开放主题覆盖**：`/` 的登录/注册/找回是固定默认前台主题的认证视图；`/install` 是内核自包含 HTML（仅 logo 配色无主题入口）。后台敏感表单：用户新建与含角色/状态/密码/联系方式变更的用户保存、个人资料敏感变更、日志导出、主题/插件上传启用删除、内置插件设置保存（SMTP 保存/测试发送、Aliyun、QQ）、动态插件设置、用户设置等带 `data-confirm-password`；服务端在操作前调用 `confirmCurrentPassword`（共用登录失败计数/账号锁/限额），失败写审计并拒绝。文章/页面保存与个人资料仅改昵称等非敏感字段时弹窗仅作统一 UX 提示，不单独触发服务端重验（已接受残余风险 L-8，见 SECURITY-COMPLIANCE §6）。主题字段/上下文契约变更须更新本文件并提升 `contract`；模板目录的 `contract` 字段用于版本识别。

## 9. 安全模式与自动降级

- `MYBLOG_SAFE_MODE=1`：前后台 `resolveTheme` 直接返回 `default`/`admin-default`，不读取自定义主题；后台默认主题在主题内继续以本地 Layui、暖白宣纸配色与浏览器默认字体呈现。
- 管理员会话访问任意前后台路由加 `?safe_mode=1`：仅当当前请求已加载 `users.role=admin` 时强制回退；普通用户/游客参数不生效，不能用于探测绕过。
- 前台主题模板解析/执行/渲染器失败：记服务器日志，写 `template/template.render.failed` 审计，用默认前台主题同上下文重跑；默认也失败才向客户端 500（不输出路径/堆栈/候选 HTML）。`plugin_page` 视图缺失属于显式回退场景：自定义主题缺少 `templates/plugin_page.html` 时回退默认主题的同视图，绝不能静默退成 `index` 首页（已签名的 `wasm-demo` 不携带该视图，走同一回退）；`/bangumi` 兼容路由由内核仅触发归属 `bangumi-wall` 的 `front_sidebar` 钩子并渲染该视图（`bangumi-wall` 由管理员自行上传已签名包，仓库/发布包/SDK 不再随附，默认主题不预载其 CSS），默认主题侧栏在 `pluginSlug` 存在时不重复执行通用 `front_sidebar`，输出再经统一消毒/外链策略与受限 CSP。
- 后台主题失败同理回退 `admin-default`；模板层始终由服务端鉴权/CSRF/能力点兜底，主题错误不可能把未授权状态当授权。前后台默认主题均加载本地 `assets/favicon.svg`。后台主题与前台主题状态分开保存：`activeTheme` 仅用于前台语言/资产，`adminTheme` 用于后台安全脚本；修复此前 `passwordConfirmDialog` 调用 `themeT` 使 `activeTheme` 回落为 `default`、后台加载 `/themes/default/assets/admin.js` 404 导致 Vditor 不初始化的故障。

## 10. 迁移与文档同步

- 前台默认主题资源来自原 PHP 设计（CSS/JS/图片/语言键，正文/标题/表单控件使用浏览器默认字体），已重写为 Go `html/template`；后台默认主题按 PHP 版视觉风格复刻为本地 Layui 2.13.8 界面（`admin.css`/`admin.js`/`admin-init.js` 为自定义布局与交互层，暖白宣纸配色变量、浏览器默认字体、`layui-layout-admin` 顶栏+浅色侧栏+内容区、`html.darkmode` 暗色模式与 `cb-darkmode` 本地记忆；不加载外部 CDN、不执行 PHP）。PHP 模板不再被加载。自定义 PHP 主题须按本节契约转换。
- 新增模板函数、上下文键、后台组件或渲染器接口，必须同批更新本文件；后台上下文契约变更提升 `admin-5`（由 `admin-4` 升级：`post_edit` 新增 `form.comments_closed` 单篇关闭评论字段，`setting_site` 的 `opts` 新增 `comments_closed` 全站关闭评论配置；`admin-4` 由 `admin-3` 清理升级：移除 `theme_list`/`plugin_list` 历史 `uploadLimit` 字节字段，仅保留 `uploadLimitMB`，并移除 `post_edit` Vditor 配置冗余 `value` 键；`admin-3` 为 v2.0.0 由 `admin-2` 升级，此前 `admin-1→admin-2` 为二期签名/能力字段），前台保持 `front-1`。本次文档同步覆盖 `/admin/...` 路径、`admin-3` 菜单分组/图标上下文、默认后台 PHP 风格复刻（宣纸色板/衬线字体/三栏骨架/明暗切换/用户下拉/移动端抽屉/全部 17 个页面模板）、CSP 下 Vditor 工具栏图标预载（同源外部 `ant.js` + `id="vditorIconScript"`，不放宽 `script-src 'self'`）、`admin-init.js` 外部暗色预应用、Layui 表单/确认层/密码弹窗样式、Vditor 根因修复与提交同步、`favicon.svg`、后台主题与前台主题状态隔离、后台渲染页严格 CSP（`script-src 'self'`，无 `script-src 'unsafe-inline'`）、`post_edit` Vditor 配置改为 `data-editor-config` 由 `admin.js` 解析、后台主题内联可执行脚本/内联事件属性静态拒绝、主题启用隐藏 `img_confirm=1` 一键确认与 MB 空间单位（`uploadLimitMB`、约 0.004 MB/键、后台语言包 `%s MB` 格式）；该批变更当时契约保持 `admin-3`。`admin-4` 清理同步更新契约版本、`theme_list`/`plugin_list` 上下文文档（仅 `uploadLimitMB`）、Vditor 配置键清单与相关测试断言。本次 `admin-5` 同步更新契约版本、`post_edit` 的 `form.comments_closed` 与 `setting_site` 的 `opts.comments_closed` 上下文文档，并记录评论关闭改为系统级（文章编辑页单篇关闭 + 站点设置全站关闭，写入 `options.comment_closed_posts`/`options.comments_closed`；移除 `comment-guard` 内置模块与 `plugins/comment-close` 示例；保留 `comment_area_state`/`comment_write_allowed`/`comment_pre_save` 扩展点，内核在服务端独立强制）；`admin-5` 仅新增字段/选项、不删除 `admin-4` 既有上下文键。本轮同批同步：M20 系统级评论关闭（`post_edit` checkbox `name="comments_closed" value="1"` 文案「关闭评论」、`setting_site` 全站开关文案「关闭全站评论」、`single.html` 简洁 `theme.comment.closed` 提示）；M22 列表内联 POST 隐藏 `return`（`post/list`/`comment/list`/`user/list`，服务端白名单校验，缺失/非法回退旧目标）；M23 非内置插件启用/禁用均可卸载（L1 内置不渲染卸载、服务端仍 `confirmCurrentPassword` 校验）与导航顶级项拖拽排序（`setting_nav` 隐藏 `nav_order`、仅顶级行手柄、`admin.js` `initNavSort` 整组移动子项、`admin.css` 拖拽样式）；`pluginSlug` 存在时抑制通用 `front_sidebar` 的规则不变，`bangumi-wall` 不再是随附插件（`plugin_page` 供自行上传已签名包，主题不再存放插件 CSS）。**M26 同步（2026-12-21）**：插件自有 CSS/JS 从 `<PluginDir>/<slug>/assets/` 自动发现并由内核注入 `{{doAction "front_head"}}`/`{{doAction "front_footer"}}`（当前请求缓存、稳定排序、只读普通 `.css/.js`、路径/数量限额、包签名门禁），主题模板无需新增调用或上下文键，前台保持 `front-1`、后台保持 `admin-5`；`web/themes/wasm-demo` 删除 `assets/bangumi-wall.css` 与 `templates/header.html` 引用并以 `release-2027` 新公钥重签（`release-2026` 继续用于三个 hello-world）；仓库 `.gitattributes` 对四个已签名包目录标记 `-text` 防换行破坏签名；测试见 `internal/app/plugin_assets_test.go`（含主题不再含 `bangumi-wall.css` 引用断言）。另新增前台 `plugin_page` 视图上下文与回退规则（`pluginHtml/pluginTitle/pluginSlug`，仅默认主题内置模板，已签名 `wasm-demo` 不修改并回退默认 `plugin_page`，自定义主题缺视图回退默认 `plugin_page`、无内联脚本约束，默认侧栏在 `pluginSlug` 存在时抑制通用 `front_sidebar`，前台契约保持 `front-1`）。测试见 `internal/app/unit_test.go`（全部主题模板解析、后台完整性正反用例）、`internal/app/admin_csp_test.go`（后台渲染响应 CSP 头、`post_edit` 无内联可执行脚本、`vditorIconScript` 外部预载与顺序、`data-editor-config` 字段与转义回读、`admin.js` 解析约定、内联脚本/事件属性拒绝正反用例）、`internal/app/admin_theme_style_test.go`（PHP 风格关键标记/暗色变量/同源外部脚本与无内联事件/密码弹窗与插件一键授权回归）、`internal/app/admin_ui_test.go`（非内置插件启用/禁用卸载表单与 L1 内置不渲染卸载、导航 `nav_order`/仅顶级手柄/`admin.js`/`admin.css` 拖拽标记、`navRowOrder` 规范化）、`internal/app/admin_return_test.go`（`return` 白名单/开放重定向与注入拒绝、列表模板隐藏 `return`、真实 MySQL 重定向保留筛选分页）、`internal/app/comment_system_test.go`（系统级评论关闭：选项默认值、全局/单篇关闭判定与清单维护、区域态与写入拦截、模板简洁标签与语言包键校验）、`internal/app/theme_activation_test.go`（主题一键启用隐藏 `img_confirm=1`/声明主机预填/上传与存储空间单位 MB 文案/语言包单位校验/严格 CSP 无内联脚本）、`internal/app/plugin_authorize_test.go`（插件预填/授权字段与 MB 文案）、`internal/app/plugin_page_test.go`（`/bangumi` 路由归属过滤与单次分发/输出消毒/默认主题模板渲染/CSP/`wasm-demo` 回退/fail-open 与默认模板解析）、`internal/app/reauth_coverage_test.go`（敏感表单 `data-confirm-password`）、`internal/app/integration_test.go`（真实 MySQL 新后台 HTTP 与旧路径 404）、`internal/app/phase2_integration_test.go`（真实 MySQL 签名主题渲染/篡改回退）、`internal/render` 与 `internal/wasm`；另用无头 Edge 完成全部后台页面、Vditor 载入/输入/保存回读、密码弹窗、Layui 确认层、侧栏/用户菜单/移动端视觉检查（本次 PHP 风格复刻与 Vditor 图标预载变更以静态渲染/CSP/模板测试与 go test 验证为主，实际浏览器验证受本机环境限制时以测试结果为准）。**M28–M30 安全审阅同步（2026-12-21）**：契约仍为 `front-1`/`admin-5`；`setting_site`/`setting_security` 的 `opts` 改为内核白名单 `adminSettingOpts`（不含 `plugin_*` 或插件密钥）；后台用户新建与内置插件设置页表单补充 `data-confirm-password` 并由服务端重验当前密码；插件清单 `slug` 强制与目录名一致、`post_pre_save` 改写结果复验边界见 [PLUGINS.md](PLUGINS.md) §3.4/§4.1；残余风险 L-8（文章保存/个人资料弹窗标记）与 L-3（User 完整结构对可信主题可见）见 [SECURITY-COMPLIANCE.md](SECURITY-COMPLIANCE.md) §6。**M11 同步（2026-12-22）**：前后台默认主题移除衬线/宋体字体栈（`--font-serif`/`--font-sans`）及对应 `font-family` 引用，正文/标题/表单控件改用浏览器默认字体（后台 `font-family: initial` 覆写 Layui 默认字体栈、表单控件继承），代码保留等宽字体；`admin_theme_style_test.go` 更新为断言后台默认主题不含衬线/宋体字体栈并保留等宽字体标记。
