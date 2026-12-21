# 部署与运维

## 1. 环境变量

运行配置默认从工作目录 `.env`（可用 `-env-file` 指定）读取并载入进程环境，系统环境变量保持最高优先级；敏感配置不写入代码、数据库或版本库。计划附录 A 的变量与迁移新增变量如下：

| 变量 | 必填 | 默认 | 说明 |
|---|---|---|---|
| `MYBLOG_DSN` | 是 | — | MySQL DSN。计划格式 `user:pass@tcp(host:3306)/db?parseTime=true&loc=Local&charset=utf8mb4`。驱动会强制 `parseTime=true`、`loc=Local`、禁用客户端插值/多语句；`charset=utf8mb4` 被消费并映射为 `utf8mb4_general_ci`（go-sql-driver 不把 `charset` 当连接参数，继续透传会报 1193）。不支持其它字符集。密码可含 `@` 以外的 DSN 特殊字符时按驱动规则转义。 |
| `MYBLOG_PREFIX` | 否 | `cb_` | 表前缀，只允许字母数字下划线，最长 32 字符；所有 SQL 表名经 `DB.Table` 加前缀。 |
| `MYBLOG_ENV` | 否 | `production` | `production` / `development`。无论哪种模式，HTTP 错误响应均不输出路径、SQL、堆栈或 panic 细节；生产错误只进服务器日志。 |
| `MYBLOG_ADDR` | 否 | `127.0.0.1:8080` | 监听地址；`-addr` 可覆盖。建议只监听回环，由 OpenResty/1Panel 终止 TLS 反代。 |
| `MYBLOG_UPLOAD_DIR` | 生产必填 | `uploads` | 上传根目录；只读静态输出到 `/uploads/YYYY/MM/<md5>.<ext>`，只服务图片扩展，不执行脚本。应与代码/主题目录分离并纳入备份。 |
| `MYBLOG_PLUGIN_DIR` | 生产必填 | `plugins` | L2/L3 插件包运行目录（`<slug>/plugin.json` + `main.lua` 或 `plugin.wasm`/`main.wasm` + 可选 `langs/`、`external-media.json`）。随仓库示例是只读种子，生产指向独立可写持久目录；启用安装后才生效。 |
| `MYBLOG_THEME_DIR` | 生产必填 | `web/themes` | 主题目录根，包含 `default/` 与 `admin-default/` 以及上传的自定义主题。 |
| `MYBLOG_ASSET_DIR` | 否（新增） | `assets` | 本地第三方静态资源根目录；必须随二进制同一发布版本部署。 |
| `MYBLOG_BASE_PATH` | 否（新增） | 空 | 反代子路径挂载（如 `/blog`，以 `/` 开头、无 `..`/反斜杠）。统一 URL 生成器和请求路径剥离都会处理；反代剥离或不剥离前缀均可。 |
| `MYBLOG_SAFE_MODE` | 否 | `0` | `1` 强制前后台默认主题，忽略已启用自定义主题；管理员请求 `?safe_mode=1` 可临时回退。 |
| `MYBLOG_SESSION_STORE` | 否 | `mysql` | `mysql` 共享会话存 `plugin_data` 保留命名空间 `__core_session`，不新增表；`memory` 仅单进程开发/测试用。 |
| `MYBLOG_INSTALL_LOCK` | 否（新增） | 上传目录父目录的 `.myblog-installed` | 一次性初始化锁文件；也可用于隔离测试。存在锁或已有管理员任一条件即关闭 `/install` 与 `-init-admin`；未配置 `MYBLOG_INSTALL_TOKEN` 时 `/install` 一律 404。 |
| `MYBLOG_INIT_PASSWORD` | 否（新增，仅 `-init-admin`） | 标准输入 | 首次管理员的初始强口令；不写入 `options`/日志/进程参数。初始化成功后应从启动环境移除。 |
| `MYBLOG_INSTALL_TOKEN` | 否（新增） | 空（关闭 Web 初始化） | Web 初始化令牌。未设置时 `/install` 的 GET/POST 一律 404，只能在本机用 `-init-admin` 初始化。设置后须为 16–128 字节、合法 UTF-8、不含控制字符（非法值启动失败且错误不回显令牌值）；`/install` 表单须提交同一令牌（字段 `install_token`，SHA-256 摘要常量时间比较，按口令语义不 trim、超长/NUL 拒绝）。POST 按 IP 限流 10 次/分钟（超限 429 + `Retry-After: 60` 并写 `install.throttled` 审计）；令牌缺失/不匹配返回 403，写 `install.token_denied` 审计（仅 `reason=missing|mismatch`，不记录令牌值）。锁文件存在或已有管理员时即使配置令牌也返回 404；初始化完成后应删除令牌并重启。 |
| `MYBLOG_TRUSTED_KEY_DIR` | 否（二期新增） | 空（只用内置发布公钥） | 部署方额外受信 Ed25519 公钥目录，仅加载其中普通文件 `*.pub` / `*.pem`（≤16 KiB，X.509 PKIX PEM、32 字节原始/hex/base64）。与编译内置的 `internal/signature/trusted/*.pem` 合并去重；目录不存在、没有任何 `.pub/.pem` 或任一文件无法解析时启动失败（fail-closed），避免误配置悄悄退回弱信任。私钥绝不放这里；更新公钥文件后需重启服务。 |
| `MYBLOG_SECRET_KEY` | 否 | 空（由 `MYBLOG_DSN` 域分离派生） | 敏感选项静态加密（AES-256-GCM）与验证码 HMAC 标签的根密钥；32–128 字节、合法 UTF-8、不含控制字符，非法值启动失败且错误不回显密钥值。根材料仅在进程内参与 SHA-256 域分离派生，不写入数据库；为空时改用 `MYBLOG_DSN` 派生。轮换或修改 DSN/SecretKey 会导致既有密文无法解密、旧验证码标签无法匹配，详见 §1.2。 |
| `MYBLOG_SMTP_PASSWORD` | 否 | 空（使用 `options` 保存值） | `smtp-mailer` 授权码环境注入；设置后优先于数据库保存值，后台设置页显示“已由环境变量提供”并跳过写库该密钥，值不回显、不入日志。 |
| `MYBLOG_ALIYUN_ACCESS_KEY_SECRET` | 否 | 空（使用 `options` 保存值） | `aliyun-sms` AccessKeySecret 环境注入；优先级与显示/不回显行为同上。 |
| `MYBLOG_QQ_APPKEY` | 否 | 空（使用 `options` 保存值） | `qq-login` APP Key 环境注入；优先级与显示/不回显行为同上。 |
| `MYBLOG_QQ_SECRET` | 否 | 空（使用 `options` 保存值或自动生成） | `qq-login` OAuth 状态签名密钥环境注入；设置后优先返回且不再写库自动生成值；后台显示“已由环境变量提供”，不回显。 |

安全项（登录阈值/锁定分钟/会话超时/日志留存/密码过期与历史/IP 标头开关与名称/可信代理 IP/CIDR `trusted_proxy_cidrs`/外链图片主机/debug/`require_signed_packages`）不在环境变量中硬编码，存 `options` 表，由后台「安全设置」维护（敏感保存需重验当前密码）；评论关闭相关 `comments_closed`（默认 `0`）与 `comment_closed_posts`（JSON 数字数组）也存 `options`，分别由后台站点设置与文章编辑页维护，启动仅补缺省不覆盖既有值，无新增环境变量。默认水位见 README 与 [SECURITY-COMPLIANCE.md](SECURITY-COMPLIANCE.md)。`trusted_proxy_cidrs` 缺省 `127.0.0.1/32,::1/128`（仅本机回环反代）：管理员可按 IP/CIDR 配置可信代理白名单（逗号/空白/换行分隔，裸 IP 自动归一为 `/32` 或 `/128`，去重；任一非法项或超长整体拒绝保存且不产生部分更新；留空表示不信任任何转发头；存储值损坏时 fail-close 不信任任何转发头）。该列表同时约束 `X-Forwarded-Proto` 与客户端 IP 解析：仅当直连对端命中可信列表时才采信转发头，否则回退 `RemoteAddr`。`require_signed_packages` 缺省 `1`：仅接受受信 Ed25519 签名有效的 L3 Wasm 插件与带 `renderer.wasm` 的主题；管理员显式关闭后允许**未签名**包，但携带未知密钥/坏签名/摘要不符的包仍拒绝。新库与存量库启动都只补缺省值，不覆盖管理员已保存设置。

### 1.1 `.env` 本地配置（v1.2.0 引入，v2.0.0 继续适用）

- **快速开始**：发布包根目录提供 `.env.example`，复制为 `.env` 并把 `MYBLOG_DSN` 等占位符替换为真实值。在解包后的 `My-Blog-Go-<version>/` 根目录运行发布包二进制 `./bin/myblog-linux-amd64`（Windows 为 `bin\myblog-windows-amd64.exe`）会自动读取当前工作目录 `.env`；若文件不存在则忽略并继续使用系统环境变量（兼容已有部署/容器 Secrets）。真实 `.env` 已被 `.gitignore` 忽略，不得提交、打进插件/主题包或放进可被静态服务的目录。
- **路径与命令行**：`./bin/myblog-linux-amd64 -env-file /etc/myblog/myblog.env` 读取明确指定的文件，此时文件不存在会直接报错；`./bin/myblog-linux-amd64 -env-file ""` 完全禁用文件加载（Windows 用 `bin\myblog-windows-amd64.exe`）。`-addr` 只覆盖监听地址。`-version` 不读取 `.env` 也不连接数据库。修改 `.env` 后重启进程生效，不支持热重载。源码构建/开发时可直接使用 `go run ./cmd/myblog ...` 或本地构建的 `./myblog`（见 §6），参数语义相同。
- **优先级**：命令行 `-addr` > 系统环境变量 > `.env` 文件最后出现值 > 代码默认值。进程环境中只要该键**存在**（哪怕值为空）就不会被 `.env` 覆盖，便于容器/1Panel 按环境覆盖个别项。`.env` 仅设置当前进程环境，不会改写系统环境或数据库；文件中的重复键后者覆盖前者，未设置的键首次加载后再次调用不会覆盖已有值。
- **语法**：UTF-8，可带 BOM、CRLF 或 LF，文件必须是普通文件且 ≤256 KiB。空行与 `#` 注释行忽略；支持可选 `export ` 前缀、`KEY = value` 两侧空白、单引号字面值、双引号值（`\n \r \t \\ \"` 转义，未知转义保留反斜杠以免破坏 Windows 路径）及未加引号值。未加引号值的行尾注释 `#` 必须位于空白之后，裸 `#` 字符按普通字符保留；引号值后只能有空白或 `#` 注释。不支持多行值、`${VAR}` 变量展开、命令替换或转义反引号；DSN 密码含特殊字符时推荐用单引号包住整个值。`KEY=` 或 `KEY=""` 表示显式空字符串（可选项回退默认值，`MYBLOG_DSN` 为空则报错）。
- **键白名单**：只允许 `MYBLOG_*` 命名、由字母数字下划线组成的键；混入 `PATH`、`GODEBUG`、`HTTP_PROXY` 等其它键会拒绝整份文件，避免污染进程环境。`MYBLOG_INIT_PASSWORD` 可用于 `-init-admin` 一次性读取（仍可由系统环境覆盖或交互式 stdin 输入），初始化后应从 `.env` 删除；`MYBLOG_INSTALL_TOKEN` 也可由 `.env` 提供（保持注释即关闭 Web 初始化），初始化完成后应删除并重启进程。未知的 `MYBLOG_*` 键无害保留给未来/外部工具，当前运行时忽略。
- **失败语义与保密**：语法错误、非法键、NUL、非 UTF-8、超限、目录/非普通文件或指定路径缺失均使启动失败；解析在任何 `os.Setenv` 之前完成，校验失败不会部分载入。错误只输出行号/键名/原因与文件基名，不回显配置值。启动日志只显示监听地址和 `env` 模式，不打印 DSN、密码、AccessKey 或 `.env` 内容。建议 `chmod 600 .env` / 属主为服务账号（Windows 用 ACL 仅授权服务账号与管理员），生产可用 Secret 挂载；程序不会把它写入源码、数据库、审计或发布包。

### 1.2 敏感配置加密与密钥轮换

- **静态加密范围**：`options` 表中的敏感键（`plugin_smtp-mailer_password`、`plugin_aliyun-sms_access_key_secret`、`plugin_qq-login_appkey`、`plugin_qq-login_secret`，以及 `plugin_*_password/_secret/_appkey/_token` 等敏感命名）保存时统一使用标准库 AES-256-GCM 加密，密文带 `enc:v1:` 版本前缀（随机 nonce，AAD 绑定选项键名）。`loadOptions`/`GetOption`/`SetOption`/`setOption` 一致透明处理；历史明文值在迁移过渡期仍可读取，新保存的密钥一律为密文。解密失败时 fail-close：该键按未配置处理、`GetOption` 返回 fallback 与错误，并在服务日志记录键名与原因，绝不把密文当明文返回或输出到页面。
- **根密钥来源**：优先使用 `MYBLOG_SECRET_KEY`（32–128 字节、合法 UTF-8、无控制字符）；未设置时由 `MYBLOG_DSN` 经 SHA-256 域分离派生。两种来源各用途（选项加密、验证码标签）使用独立域分离标签，派生密钥只在进程内存在，不写入数据库、日志或页面。
- **轮换与备份**：`options` 内的插件密钥密文依赖当前根密钥。**轮换或修改 `MYBLOG_DSN`（包括数据库密码）前，应先设置持久的 `MYBLOG_SECRET_KEY` 并重启**；否则更换 DSN 后既有密文无法解密，只能在后台上传/插件设置页重新保存对应密钥。若从 DSN 派生切换到显式 `MYBLOG_SECRET_KEY`，同样需要重新保存插件密钥（或接受其回退为未配置）。修改 `MYBLOG_SECRET_KEY` 等同于轮换根密钥，需同步重新录入插件密钥。建议 `MYBLOG_SECRET_KEY` 与数据库备份分开保存（如独立 Secret/离线保管），避免数据库备份泄露即可离线解密；`.env` 权限仍应限制为服务账号可读（600/ACL）。
- **环境变量注入优先级**：`MYBLOG_SMTP_PASSWORD`、`MYBLOG_ALIYUN_ACCESS_KEY_SECRET`、`MYBLOG_QQ_APPKEY`、`MYBLOG_QQ_SECRET` 非空时优先于 `options` 保存值，运行时（SMTP/阿里云/QQ）直接使用环境值；后台插件设置页显示“已由环境变量提供”并跳过写库该密钥，表单继续保持不回显。环境值不写入数据库、审计或日志。
- **验证码静态保护**：`verify_codes.code` 仍为既有 `VARCHAR(8)`，不改表结构。新发送的验证码写入 `HMAC-SHA256(key=域分离验证码密钥, code)` 的前 8 位十六进制标签（随机 6 位码碰撞概率 2^-32，无密钥无法离线穷举原文）；核验时对 8 位十六进制标签做常量时间比对，对历史 6 位明文行保留常量时间兼容校验，新写入不再产生明文。根密钥变化会使尚未过期的验证码标签失配（TTL 最长 1 小时，通常 10 分钟），用户重新获取即可。

## 2. 1Panel / OpenResty

1. 在 1Panel「运行环境 → Go」创建运行环境，工作目录为解包后的 `My-Blog-Go-<version>/` 根目录（`assets/`、`web/themes/`、`uploads/`、`plugins/` 与 `.env` 默认均相对该目录）；将 `.env.example` 复制为 `.env`（权限 600，属主为运行账号），按上表填写后启动 `./bin/myblog-linux-amd64`（或指定 `-env-file /etc/myblog/myblog.env` / `-addr`）。仍可由 1Panel/容器环境变量覆盖个别配置。不需要 PHP、Composer、Node 或外部服务。
2. 全新安装 ZIP（`My-Blog-Go-<version>-release.zip`，顶层目录 `My-Blog-Go-<version>/`）包含且仅包含：`bin/myblog-linux-amd64`、`bin/myblog-windows-amd64.exe`、`assets/`、`web/themes/default/`、`web/themes/admin-default/`、空 `uploads/` 与 `plugins/` 目录、`.env.example`、`README.md`、`LICENSE`（`assets/admin/` 仅保留运行时使用的 `default-avatar.svg` 与 `qq-icon.png`，PHP 用的 `admin.css`/`admin.js`/`nav_sort.js`/`post-save.js` 已归档至 `legacy/`），另附 `.sha256` 校验文件；上传/插件/主题可写目录建议放到运行目录外的固定路径（备份与升级不丢）。发布包不包含 `legacy/`（归档的原 `PHP/` 源码、`migrations/` 基线 SQL、`scripts/php_lang_to_json.mjs`、`assets/langs/` PHP 语言包与未被 Go 引用的 PHP 后台资产）、`tools/`、`sdk/`、`docs/`、`.github/`、`cmd/`、`internal/` 源码、`go.mod`/`go.sum`、`plugins/` 示例包、`release/packages/` 与 `web/themes/wasm-demo/`：建表/升级 DDL 已内嵌在 Go 二进制（`internal/schema`），归档 SQL 不在运行时读取，其余均非全新安装运行必需；工作流 `forbidden_prefixes` 同时保留 `migrations`、`PHP`、`scripts` 并新增 `legacy` 作防御性禁止。插件运行示例在仓库 `plugins/` 与 `release/packages/`，官方 `hello-world-wasm/tinygo/rust` 与 `web/themes/wasm-demo` 带 `package.sig`（前者仍由 `release-2026` 公钥签名；`wasm-demo` 已移除主题内 `bangumi-wall.css` 并以 `release-2027` 新公钥重签）；可将示例目录或 `release/packages/*.zip`（当前对应 `hello-world-wasm.zip`、`hello-world-tinygo.zip`、`hello-world-rust.zip`、`wasm-demo.zip`，不再包含 `bangumi-wall.zip`）经后台上传（默认要求签名有效），不要直接把整个源码 zip 或全新安装包当插件包上传。插件自有 CSS/JS 应放在 `<PluginDir>/<slug>/assets/`，由内核在启用后自动注入前台 `front_head`/`front_footer`（默认受插件包签名门禁）；主题不再存放插件 CSS/JS。`bangumi-wall` 不再随仓库/发布包附带；如管理员自行上传已签名 `bangumi-wall` 包，内核保留的 `/bangumi` 兼容整页路由与 `plugin_page` 视图仍可使用。`sdk/`、`tools/signpack/` 是开发/发布工具，不需要部署到生产。
3. 站点反向代理到 `127.0.0.1:8080`；强制 HTTPS、保留 `X-Forwarded-Proto: https`（由反代覆盖而非透传客户端值）。Go 仅在 TLS 直连，或直连对端 IP 命中 `options.trusted_proxy_cidrs`（默认 `127.0.0.1/32,::1/128`，即本机回环反代）且 `X-Forwarded-Proto` 首跳为 `https` 时，为 `cb_sid` 会话 Cookie 加 `Secure`；同时 Cookie 始终 `HttpOnly; SameSite=Lax; Path=/`。若反代经其他内网/容器地址连接（对端非回环），须在后台「安全设置」把该代理 IP/CIDR 加入可信代理列表，否则转发头不被信任、Cookie 不会带 `Secure`；列表留空表示不信任任何转发头（此时只有 TLS 直连才带 `Secure`），其他内网直连客户端默认也不被信任。`X-Forwarded-Proto` 只影响 `Secure` 标记，不用于鉴权或客户端 IP（客户端 IP 仍按 `ip_header_enabled` 与 `ip_header_name` 单点解析，且仅在直连对端命中 `trusted_proxy_cidrs` 时采信标头，否则回退 `RemoteAddr`；`ip_header_enabled` 默认关闭）。
4. **不要**把 `MYBLOG_UPLOAD_DIR`、主题或插件目录映射成可执行 PHP/脚本的 Web 根。Go 只显式提供 `/assets/`、`/uploads/`、`/themes/<theme>/assets/`、`/plugins/<slug>/assets/` 的只读静态处理，拒绝隐藏路径、`..`、反斜杠、目录列举和上传目录中的非图片扩展；插件静态路由仅服务 `assets/` 子目录，插件上传 zip 白名单允许 `.css`/`.js` 静态资源但仍拒绝 `.html`/`.php` 等服务端可执行类型。启用插件自有 `.css`/`.js` 由内核注入前台 `front_head`/`front_footer`，不放松同源 CSP。
5. 生产建议限制管理后台来源 IP 或附加反代认证；应用自身的口令策略、锁定、CSRF、鉴权与审计不可用反代配置替代。
6. 签名密钥运维：官方示例由内置两把发布公钥验证——`release-2026-ed25519.pub.pem`（key_id `899f5e64e440a6adbfe62b36b4f2afb0308e38d548a53b5df2c2710efb936124`，签 `plugins/hello-world-wasm/tinygo/rust`）与轮换新增的 `release-2027-ed25519.pub.pem`（key_id `710c3b1220e0e11687814fa82437871addaf12bd4d8abc981c3f1aceccb165a9`，重签 `web/themes/wasm-demo`），对应私钥均不随包分发；2027 私钥仅在仓库外临时目录生成、重签并离线验签后销毁，公钥复制入库。自建扩展用 `go run ./tools/signpack keygen -out-dir <仓库外受保护目录>` 生成密钥对，将 `.private.pem` 离线保管（权限仅发布者可读、建议 HSM/KMS 或离线介质，不进源码/数据库/服务器运行目录），将 `.pub.pem` 部署到各节点的 `MYBLOG_TRUSTED_KEY_DIR` 后重启；轮换时先发布新公钥再逐步换签。`signpack sign -kind plugin|theme -slug <slug> -dir <包目录> -key <私钥>` 仅在**LF 换行**的包副本最终确定后执行，改任何文件（含 README/CSS）都要重签；`signpack verify` 可离线核验（内置+额外公钥）。仓库 `.gitattributes` 已对四个已签名包目录标记 `-text`，避免 Windows `core.autocrlf` 把已签 LF 文本换成 CRLF 破坏签名；部署方自行签发并上传的包也应在 LF 副本签名后保持字节不变。

## 3. 初始化与存量 PHP 库升级

- 首次启动：`New` 幂等执行 `schema.Ensure`（8 张表）并仅插入不存在的默认选项；不会覆盖 PHP 站已有设置。
- 管理员创建：默认通过本机 CLI：`MYBLOG_INIT_PASSWORD='…' ./bin/myblog-linux-amd64 -init-admin -username admin`（未设置口令时从标准输入读取；Windows 用 `bin\myblog-windows-amd64.exe -init-admin -username admin`；源码构建/开发时可用 `go run ./cmd/myblog -init-admin -username admin`）。Web 初始化入口 `/install` 默认关闭：未配置 `MYBLOG_INSTALL_TOKEN` 时 GET/POST 一律 404，只能使用 CLI。如需临时开放 Web 初始化，在 `.env` 或环境设置 `MYBLOG_INSTALL_TOKEN`（16–128 字节、合法 UTF-8、不含控制字符；非法值启动失败且错误不回显令牌值）并重启，访问 `/install` 时表单须提交同一令牌（字段 `install_token`，常量时间比较）。`/install` 的 POST 受 IP 10 次/分钟限流（超限 429 + `Retry-After: 60`，审计 `install.throttled`）；令牌缺失/不匹配返回 403 并写 `install.token_denied` 审计（仅 `reason=missing|mismatch`，不记录令牌值）。仅当锁文件不存在且无管理员时可用（与 CLI 共用 DB 命名锁 `install_init`、bcrypt 统一策略与 `admin.init` 审计）。成功后写锁文件；之后 `/install` 返回 404（即使仍配置令牌）。初始化完成后请删除 `MYBLOG_INSTALL_TOKEN` 并重启。若数据库已有 PHP 安装的管理员，即使没有锁文件也视为已安装。
- 从旧 PHP 结构升级：先离线备份，再运行 `./bin/myblog-linux-amd64 -upgrade-schema`（Windows 为 `bin\myblog-windows-amd64.exe -upgrade-schema`；源码构建/开发用 `go run ./cmd/myblog -upgrade-schema`）。流程与 PHP `Schema::upgrade` 相同：命名锁 → 重复手机号只读探测（重复则停止，人工处理后重跑）→ 补 `users.phone_identity` STORED 生成列、`uk_phone`、`logs.idx_created` → `schema_version=2` → `schema.upgrade` 审计。失败/中断可重复执行；DDL 在 MySQL 5.7 会隐式提交，回滚方案为恢复升级前备份（该改动只加不删，回滚到 PHP 代码仍兼容）。
- 密码历史表：仅当管理员将 `pwd_history_count` 设为大于 0 时，在保存安全设置前调用 `CREATE TABLE IF NOT EXISTS <prefix>password_history`；失败则不启用策略并写审计。关闭历史不自动删表，避免破坏审计/回滚。
- 双跑：Go 与 PHP 可同时使用同一数据库；两版会话不互通。共享限流 `plugin_data.__core_throttle` 与 `options` 安全项；业务表结构未新增字段。切流前公告重新登录。

## 4. 灰度、回滚、备份

- 灰度按 OpenResty 路径或 Cookie 切流；观察 5xx、登录失败锁定、日志查询、主题/渲染 fallback 审计。建议先测试域名只读验证首页/文章/搜索结果，再切写流量。
- 回滚只改反代回 PHP 代码；Go 没有不可逆数据迁移，演示密码历史表是按功能预留、默认为 0，回滚前可确认 `pwd_history_count=0`。回滚后仍由 PHP 服务旧会话，Go 会话可过期自动清理。`.env` 属部署本地密钥，升级/回滚二进制时保留，备份应与数据库备份分开加密保管并限制访问。
- 审计日志只增：`mysqldump` 每日导出到异地并保留 ≥180 天，应用惰性清理只删除超过 `max(180, log_retention_days)` 天的行；不要用业务账号授予无审计的日志改删权限。`-upgrade-schema`/初始化/后台导出等敏感动作也有审计。
- 升级二进制：先备份（含安全保存的 `.env`），上传新二进制与静态包，重启进程，查看 stdout 日志出现 `listening on` 并验证首页、后台登录与日志查询；无数据库迁移时秒级完成。应用不会覆盖或回滚 `.env`；升级到 v1.2.0 后既可用 `.env`，也可继续只靠环境变量运行。升级到本版本后，插件设置页保存的敏感密钥会以 `enc:v1:` 密文写入 `options`（历史明文仍可读）；升级前请规划持久 `MYBLOG_SECRET_KEY`，详见 §1.2。回滚到不识别 `enc:v1:` 的旧版本前，需在后台重新保存相关插件密钥为旧格式，或确认改用环境变量注入，避免旧版把密文当明文使用。
- v2.0.0 后台重建注意：后台入口改为 `/admin`，旧 `user/index.php?m=...` 返回 404、不做重定向；1Panel 仅需保留二进制、`.env`、`web/themes/admin-default/assets/`（新版同时需要 `assets/vendor/layui/`，发布包已含）并重启。自定义后台主题须按当前 `admin-5` 契约更新（含 `admin-3` 引入的 `menuGroups`/图标/选中态与 Layui 布局；`admin-4` 起移除 `theme_list`/`plugin_list` 历史 `uploadLimit` 字节字段，仅保留 `uploadLimitMB`，并移除 Vditor 配置冗余 `value` 键；`admin-5` 新增 `post_edit` 的 `form.comments_closed` 与 `setting_site` 的 `opts.comments_closed`）。前台主题与 `.env` 无需改动。升级前浏览器缓存的自定义 CSS/JS 如异常可强制刷新。
- M20–M23 升级注意（2026-12）：评论关闭为系统级——`options.comments_closed`（全站，默认 `0`，后台站点设置开关）与 `options.comment_closed_posts`（单篇，JSON 数字数组，后台文章编辑页「关闭评论」）由内核在服务端独立拦截评论新增/修改/删除，启动补缺不覆盖既有设置；不再有 `comment-guard` L1 模块或 `comment-close` 插件，无需环境变量或表结构变更。`bangumi-wall` 不再随仓库/发布包附带，发布包 `release/packages/` 仅对应 `hello-world-wasm`/`hello-world-tinygo`/`hello-world-rust`/`wasm-demo`。后台文章/评论/用户列表内联操作通过白名单校验的 `return` 字段保留筛选/分页（缺失或非法回退旧目标）；非内置插件启用/禁用状态均可直接卸载（仍重验当前密码与 CSRF，L1 内置只可禁用）；导航设置支持顶级项拖拽排序（`nav_order` 整型白名单校验，子项随顶级项移动）。以上均无新增环境变量。
- M26 升级注意（2026-12-21）：启用中且目录存在的插件，其自有 `.css`/`.js` 现由内核扫描 `<PluginDir>/<slug>/assets/` 并自动注入前台 `front_head`/`front_footer`（同源 `/plugins/<slug>/assets/…`，每插件/总量限额、稳定排序、每请求缓存）；主题不再承载插件 CSS/JS，已签名 `wasm-demo` 已删除 `assets/bangumi-wall.css` 与 header 引用并以新增内置公钥 `release-2027-ed25519.pub.pem` 重签（`release-2026` 仍用于三个 hello-world 插件）。插件上传白名单新增 `.js`（仍拒绝 `.html`/`.php` 等），静态路由仅服务 `/plugins/<slug>/assets/`。**签名门禁不变**：默认 `require_signed_packages=1` 时，插件自有 CSS/JS 仅在包签名有效时注入；显式关闭为 `0` 时未签名包可注入但携带无效 `package.sig` 仍跳过。自定义主题/插件若曾把插件 CSS/JS 放在主题 `assets/`，请迁移到插件 `assets/` 并重签包；模板只需保留 `{{doAction "front_head"}}`/`{{doAction "front_footer"}}`，上下文契约（`front-1`/`admin-5`）不变。仓库签入包换行由 `.gitattributes` `-text` 固定为 LF，升级/重签时勿转换字节。无新增环境变量或数据库字段。
- 二期升级注意：`options.require_signed_packages` 新库/存量缺失时自动补为 `1`。旧版本已启用的未签名 L3 插件或自带 `renderer.wasm` 的主题，升级重启后启动加载/渲染验签会拒绝并留痕；先由受信发布者重签并把公钥部署到 `MYBLOG_TRUSTED_KEY_DIR`，或经管理员在安全设置显式关闭开关后再观察/决定（不建议用关闭代替签名）。普通 L2 Lua 插件与无 `renderer.wasm` 的模板主题不受该门禁影响。
- 可信代理升级注意：`options.trusted_proxy_cidrs` 新库/存量缺失时自动补为 `127.0.0.1/32,::1/128`。若现行反代经宿主机回环连接（如 1Panel 反代到 `127.0.0.1:8080`）无需改动；若反代经其它内网/容器 IP 直连 Go，升级后 `X-Forwarded-Proto: https` 不再被信任，需在后台「安全设置」把反代 IP/CIDR 加入可信代理列表，恢复 HTTPS 下 Cookie `Secure`。
- M28–M30 安全审阅修复注意（2026-12-21）：后台新建用户（含 `admin`）与内置 SMTP/Aliyun/QQ 设置保存、SMTP 测试发送均须服务端重验当前密码（表单带 `data-confirm-password`）；`clientIP` 与 `isHTTPS` 对齐，仅在直连对端命中 `trusted_proxy_cidrs` 时采信 `ip_header_enabled` 配置的 IP 标头，若已开启 IP 标头且反代经其他内网/容器地址连接，请把反代 IP/CIDR 加入可信代理列表，否则客户端 IP 回退 `RemoteAddr`；自定义后台主题不可覆盖当前启用中的自定义后台主题；Lua/Wasm 插件清单 `slug` 必须与目录名一致；QQ 登录遵守账号锁定状态；插件卸载/孤儿清理同时移除 `wasm_grants_<slug>` 与图片授权派生键；`post_pre_save` 插件改写结果会再次校验长度与封面白名单；选项写库失败返回 500 并记失败审计（逐项写入不构成跨选项事务）。站点/安全设置模板只接收白名单选项（不含 `plugin_*` 密钥），依赖读取插件密钥的自定义后台主题不再获得这些键。无新增环境变量或数据库字段。
- 单实例部署时 `memory` 会话可用于开发；多实例或 1Panel 重启不丢会话必须用 `mysql`。Lua 沙箱不提供硬内存隔离，只应安装可信 L2；动态启用上限 16 个，L2 建议独立监控进程内存。

## 5. 日志、错误与健康检查

- stdout/stderr 只输出运行日志，敏感值不入日志；panic 被最外层恢复并仅向客户端返回通用 500，堆栈只写服务器日志。
- `/`、`/assets/...`、`/uploads/...` 可用于反代健康检查；登录后访问 `/admin/dashboard` 验证数据库、会话、后台模板与静态资源；文章编辑页 `/admin/post/edit` 应显示本地 Vditor 编辑器和预览分栏。
- 排查时优先查「日志中心」；它默认近一个月窗口、每页 20 条、查询本身写 `log.view`，导出须重验密码、最多 5000 条、UTF-8 BOM CSV 且对公式前缀加单引号中和。匹配记录超过 5000 条时仅导出最近 5000 条：响应头会带 `X-Audit-Export-Truncated: 1`，并在 CSV 末尾追加本地化的截断提示行（提示仅导出最近 5000 条、请缩小筛选范围后重新导出）；可通过该响应头或末行提示识别导出已截断。未超限时不应出现该响应头与提示行。

## 6. 构建与测试环境

- `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o myblog ./cmd/myblog` 生成静态单二进制；`-version` 应输出 `myblog 2.0.0`。`.env` 解析由 `internal/config/dotenv.go` 用 Go 标准库实现，不引入 dotenv 第三方依赖；后台 UI 仅使用仓库本地 `assets/vendor/layui`、`assets/vendor/vditor` 及主题 CSS/JS，不新增 Go 依赖或 CDN。
- SDK 示例是可选构建链：`sdk/assemblyscript` 用锁定 `assemblyscript 0.28.21`（`npm ci && npm run build`，Node 仅构建期需要）；`sdk/rust` 用 Rust stable + `wasm32-unknown-unknown`（无外部 crate，`build.ps1` 用 `--locked`）；`sdk/tinygo` 用 TinyGo 0.45+ bare `wasm-unknown` reactor（v0.45.0 工具链注意事项见 `sdk/tinygo/README.md`）。三者运行时均无 WASI 导入；服务运行不依赖 Node/Rust/TinyGo。
- 历史本机测试以 Windows amd64、Go 1.27.5、真实 MySQL 5.7.38（独立临时实例）运行；当时 `go.mod` 声明 `go 1.22`，依赖锁定为与 Go 1.22 兼容的版本。目标要求 MySQL ≥5.7.44，本机未能取得该确切补丁版，使用同系列 5.7.38 验证 SQL/事务/命名锁/生成列；生产请用 5.7.44+ 或 8.0 的 InnoDB。
- 2026-12-21 当前工具链升级为 Go 1.27.5（`go.mod` 声明 `go 1.27.0`、`toolchain go1.27.5`），依赖升级为 mysql v1.9.3、x/crypto v0.61.0、x/net v0.65.0、goldmark v1.8.8、bluemonday v1.0.27、gopher-lua v1.1.1、wazero v1.8.2；Linux amd64 下 `gofmt`、`go vet`、全量 `go test -race`、Linux/Windows 静态构建均通过，`govulncheck v1.11.0` 可到达漏洞为 0。新版 `gosec v2.30.0` 仍报告存量代码检查项，需另行治理；纳入工作流后应保持阻断门禁。
- `go test -race ./...` 本机使用仓库外便携 GCC（仅命令内 `CC/PATH/CGO_ENABLED=1`，未修改系统或仓库）；CI 用 Ubuntu 默认 C 工具链。

## 7. 自动打包与发布工作流

- `.github/workflows/package.yml` 在 push `master`/`main`、tag `v*` 与 `workflow_dispatch` 触发；仅在 Ubuntu runner 用 Go 1.22.x 以 `CGO_ENABLED=0 -trimpath` 构建 `linux/amd64`（`bin/myblog-linux-amd64`）与 `windows/amd64`（`bin/myblog-windows-amd64.exe`）静态二进制，并运行 Linux 二进制 `-version` 核对版本。
- 版本优先取 `v*` tag 去掉前缀 `v`，否则从源码版本常量解析（当前 `2.0.0`；`appVersion` 位于 `internal/app/app.go`，`cmd/myblog/main.go` 的 `myblog <version>` 为运行输出）；产物为 `My-Blog-Go-<version>-release.zip`（顶层目录 `My-Blog-Go-<version>/`）及 `My-Blog-Go-<version>-release.zip.sha256`（格式 `<sha256> *<文件名>`）。
- 包内仅含全新安装资源：两个二进制、`assets/`、`web/themes/default/`、`web/themes/admin-default/`、空 `uploads/` 与 `plugins/`、`.env.example`、`README.md`、`LICENSE`；工作流在产出后校验 ZIP 包含全部必需资源（含仍在运行资产中的 `assets/admin/default-avatar.svg`、`assets/favicon.svg` 等标记），且不含 `legacy/`（归档的原 `PHP/`、`migrations/`、`scripts/` 等文件）以及 `tools/`、`sdk/`、`docs/`、`.github/`、`cmd/`、`internal/`、`go.mod`/`go.sum`、插件示例、`release/`、`web/themes/wasm-demo/` 等禁止路径；`forbidden_prefixes` 保留 `migrations`、`PHP`、`scripts` 并新增 `legacy`。
- 每次运行均以 `actions/upload-artifact@v4` 上传 zip 与 `.sha256`；仅在 tag `refs/tags/v*` 触发的独立发布 job（仅该 job 授予 `contents: write`）使用 `gh` CLI 与 `github.token` 创建缺失的 GitHub Release，或对已存在 Release 以 `--clobber` 上传/覆盖两份附件。工作流不写入私钥或额外密钥环境变量。
- 下载校验：`sha256sum -c My-Blog-Go-<version>-release.zip.sha256`（Windows 可对照 `certutil -hashfile My-Blog-Go-<version>-release.zip SHA256`），解包后进入 `My-Blog-Go-<version>/`，复制 `.env.example` 为 `.env` 并按 §1 配置后启动 `./bin/myblog-linux-amd64`。
