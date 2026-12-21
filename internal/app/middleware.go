package app

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"
)

const maxRequestBodyBytes = 26 << 20 // 头像/文章配图上限定为 10 MiB，外层留 multipart 编码余量。

// ServeHTTP 是唯一 HTTP 入口：安全头、会话、CSRF 与方法约束先于任何业务动作。
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("[myblog] panic recovered: %v\n%s", rec, debug.Stack())
			// 不把堆栈、SQL 或文件路径返回给客户端。
			http.Error(w, "服务器内部错误，请稍后再试", http.StatusInternalServerError)
		}
	}()
	if base := a.basePath(); base != "" {
		// 直连子目录部署：剥离站点基础路径；反代已剥离时保持原路径，两种挂载均可工作。
		path := r.URL.Path
		if path == base {
			r.URL.Path = "/"
		} else if strings.HasPrefix(path, base+"/") {
			r.URL.Path = strings.TrimPrefix(path, base)
		}
		if strings.HasPrefix(r.URL.RawPath, base+"/") {
			r.URL.RawPath = strings.TrimPrefix(r.URL.RawPath, base)
		}
	}
	if a.isStaticPath(r.URL.Path) {
		a.serveStatic(w, r)
		return
	}
	if !a.installDone.Load() && !strings.HasPrefix(strings.TrimPrefix(r.URL.Path, "/"), "install") {
		http.Redirect(w, r, a.basePath()+"/install/", http.StatusFound)
		return
	}
	a.RunMaintenance(r.Context())
	s, finalize, err := a.beginRequest(w, r)
	if err != nil {
		if finalize != nil {
			finalize()
		}
		if errors.Is(err, errResponseHandled) {
			return
		}
		a.logError("request bootstrap failed", err)
		a.writeInternalError(w, r)
		return
	}
	defer finalize()
	a.dispatch(s)
}

func (a *App) writeInternalError(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	w.WriteHeader(http.StatusInternalServerError)
	message := "服务器内部错误，请稍后再试"
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Accept-Language"))), "en") {
		message = "Internal server error, please try again later."
	}
	_, _ = w.Write([]byte(message))
}

func (a *App) beginRequest(w http.ResponseWriter, r *http.Request) (*reqState, func(), error) {
	opts, err := a.loadOptions(r.Context())
	if err != nil {
		return nil, nil, err
	}
	s := &reqState{app: a, w: w, r: r, ctx: r.Context(), opts: opts, cache: map[string]any{}}
	var finalize func()
	s.securityHeaders()
	w.Header().Set("Cache-Control", "no-store")
	if r.ContentLength > maxRequestBodyBytes {
		http.Error(w, "请求体过大", http.StatusRequestEntityTooLarge)
		return nil, func() {}, errResponseHandled
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	cleanup := func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}
	if r.Method == http.MethodPost {
		parsedCleanup, parseErr := parsePostBody(r)
		if parsedCleanup != nil {
			cleanup = parsedCleanup
		}
		if parseErr != nil {
			http.Error(w, "无效的表单请求", http.StatusBadRequest)
			log.Printf("[myblog] parse form: %v", parseErr)
			return nil, cleanup, errResponseHandled
		}
	}
	if cookie, err := r.Cookie(sessionCookie); err == nil && validSessionID(cookie.Value) {
		sess, err := a.sessions.Load(s.ctx, cookie.Value)
		if err != nil {
			cleanup()
			return nil, func() {}, fmt.Errorf("load session: %w", err)
		}
		if sess != nil {
			s.sess = sess
		}
	}
	if s.sess == nil {
		fresh, err := newBlankSession()
		if err != nil {
			cleanup()
			return nil, func() {}, fmt.Errorf("create session: %w", err)
		}
		s.sess = fresh
		httpSetSessionCookie(w, r, opts, fresh.ID)
	}
	if s.sess.UID > 0 && s.sess.LastActive > 0 {
		timeout := clampInt(s.optInt("session_timeout_minutes", 30), 1, 1440) * 60
		if time.Now().Unix()-s.sess.LastActive > int64(timeout) {
			a.auditRaw(s.ctx, clientIP(r, opts), clientUA(r), s.sess.UID, s.sess.Role, "auth", "logout", "success", map[string]any{"user_id": s.sess.UID, "reason": "timeout"})
			if err := a.sessions.Delete(s.ctx, s.sess.ID); err != nil {
				a.logError("expired session delete failed", err)
			}
			fresh, err := newBlankSession()
			if err != nil {
				cleanup()
				return nil, func() {}, err
			}
			s.sess = fresh
			httpSetSessionCookie(w, r, opts, fresh.ID)
		} else {
			s.sess.LastActive = time.Now().Unix()
		}
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			a.auditRaw(s.ctx, clientIP(r, opts), clientUA(r), s.sess.UID, s.sess.Role, "security", "method.denied", "fail", map[string]any{"method": r.Method, "path": truncateText(r.URL.Path, 200)})
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return nil, cleanup, errResponseHandled
		}
		if !s.csrfValid() {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(419)
			_, _ = w.Write([]byte("CSRF token check failed"))
			return nil, cleanup, errResponseHandled
		}
	}
	finalize = func() {
		cleanup()
		if s.sess != nil && validSessionID(s.sess.ID) {
			expires := time.Now().Add(24 * time.Hour)
			if err := a.sessions.Save(s.ctx, s.sess, expires); err != nil {
				log.Printf("[myblog] session save failed: %v", err)
			}
		}
	}
	return s, finalize, nil
}

var errResponseHandled = errors.New("response already written")

// parsePostBody 解析 POST 表单并返回清理函数：multipart 临时文件必须在请求结束或
// CSRF/方法拒绝等提前返回路径上移除，避免未认证请求堆积临时文件。
func parsePostBody(r *http.Request) (func(), error) {
	cleanup := func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}
	contentType := r.Header.Get("Content-Type")
	if strings.HasPrefix(strings.ToLower(contentType), "multipart/form-data") {
		// 请求体已在 beginRequest 用 maxRequestBodyBytes(26MiB) 的 MaxBytesReader 与 ContentLength 双重限制。
		if err := r.ParseMultipartForm(8 << 20); err != nil { // #nosec G120 -- 请求体总大小已受 MaxBytesReader 上限约束
			cleanup()
			return cleanup, err
		}
		return cleanup, nil
	}
	if err := r.ParseForm(); err != nil {
		cleanup()
		return cleanup, err
	}
	return cleanup, nil
}

// dispatch 只做显式路由分发；不存在带副作用的后台 GET 动作。
func (a *App) dispatch(s *reqState) {
	path := strings.Trim(s.r.URL.Path, "/")
	if s.r.URL.Path == "/admin" || s.r.URL.Path == "/admin/" || strings.HasPrefix(s.r.URL.Path, "/admin/") {
		action := strings.Trim(strings.TrimPrefix(strings.TrimPrefix(s.r.URL.Path, "/admin"), "/"), "/")
		if action == "" {
			action = "dashboard"
		}
		s.adminAction = action
		a.handleAdmin(s)
		return
	}
	if strings.HasPrefix(path, "install") {
		a.handleInstall(s)
		return
	}
	// 兼容模式 index.php?r=... 已在 requestPath 中归一；路径按伪静态解析。
	routePath := strings.Trim(s.requestPath(), "/")
	switch {
	case routePath == "" || routePath == "/":
		a.handleFrontListing(s, "home", 1)
	case strings.HasPrefix(routePath, "page/"):
		a.handleFrontPageOrListing(s, routePath)
	case strings.HasPrefix(routePath, "post/"):
		a.handleFrontPost(s, routePath)
	case strings.HasPrefix(routePath, "category/"):
		a.handleFrontCategory(s, routePath)
	case strings.HasPrefix(routePath, "author/"):
		a.handleFrontAuthor(s, routePath)
	case routePath == "search":
		a.handleFrontSearch(s)
	case routePath == "login":
		a.handleFrontLogin(s)
	case routePath == "register":
		a.handleFrontRegister(s)
	case routePath == "forgot":
		a.handleFrontForgot(s)
	case routePath == "logout":
		if s.r.Method == http.MethodPost {
			s.logout()
		}
		s.redirect(a.urlFor(s, "home", nil))
	case routePath == "comment/save":
		a.handleCommentSave(s)
	case routePath == "comment/update":
		a.handleCommentUpdate(s)
	case routePath == "comment/delete":
		a.handleCommentDelete(s)
	case routePath == "verify/send":
		a.handleVerifySend(s)
	case routePath == "bangumi":
		a.handlePluginPageRoute(s, routePath)
	case strings.HasPrefix(routePath, "lang/"):
		a.handleLangSwitch(s, strings.TrimPrefix(routePath, "lang/"))
	default:
		if a.handleCustomRoute(s, routePath) {
			return
		}
		a.handleNotFound(s)
	}
}

const maxRedirectTargetBytes = 2048

// redirect 统一收敛跳转目标：仅允许本站 basePath 下的路径（可带查询串与锚点）与固定的
// QQ OAuth 授权入口，其余回退首页；输出由校验后的路径段/查询参数重新转义拼装，杜绝请求
// 输入直接进入 Location 响应头。
func (s *reqState) redirect(location string) {
	base := s.app.basePath()
	baseOut := ""
	if base != "" {
		for _, seg := range strings.Split(strings.TrimPrefix(base, "/"), "/") {
			baseOut += "/" + url.PathEscape(seg)
		}
	}
	target := baseOut + "/"
	if location != "" && len(location) <= maxRedirectTargetBytes && !hasUnsafeRedirectChars(location) {
		if u, err := url.Parse(location); err == nil && u.User == nil && u.Opaque == "" {
			ok := false
			queryBase := ""
			rawQuery := ""
			fragment := ""
			withFragment := false
			switch {
			case u.Scheme == "" && u.Host == "":
				rawPath := location
				if i := strings.IndexAny(rawPath, "?#"); i >= 0 {
					rawPath = rawPath[:i]
				}
				escapedPath := strings.ToLower(u.EscapedPath())
				if strings.HasPrefix(rawPath, "/") && !strings.Contains(rawPath, "//") &&
					!strings.Contains(escapedPath, "%2f") && !strings.Contains(escapedPath, "%5c") &&
					!strings.Contains(u.Path, "\\") && !hasUnsafeRedirectChars(u.Path) && !hasUnsafeRedirectChars(u.Fragment) &&
					strings.HasPrefix(u.Path, base+"/") {
					rest := strings.TrimPrefix(strings.TrimPrefix(u.Path, base), "/")
					segs := strings.Split(rest, "/")
					safe := true
					for _, seg := range segs {
						if seg == "." || seg == ".." || strings.Contains(seg, "..") {
							safe = false
							break
						}
					}
					if safe {
						built := baseOut
						if rest == "" {
							built += "/"
						} else {
							for _, seg := range segs {
								built += "/" + url.PathEscape(seg)
							}
						}
						queryBase, rawQuery, fragment, withFragment, ok = built, u.RawQuery, u.Fragment, true, true
					}
				}
			case u.Scheme == "https" && u.Host == "graph.qq.com" && u.Port() == "" && u.Path == "/oauth2.0/authorize" &&
				u.RawPath == "" && u.Fragment == "" && strings.HasPrefix(location, qqAuthURL+"?"):
				// QQ OAuth 授权地址由常量与服务端配置拼装，保留该唯一受信外部入口。
				queryBase, rawQuery, ok = qqAuthURL, u.RawQuery, true
			}
			if ok {
				out := queryBase
				if rawQuery != "" {
					emitted := false
					for _, pair := range strings.Split(rawQuery, "&") {
						if pair == "" {
							continue
						}
						rawKey, rawVal := pair, ""
						if eq := strings.IndexByte(pair, '='); eq >= 0 {
							rawKey, rawVal = pair[:eq], pair[eq+1:]
						}
						key, kerr := url.QueryUnescape(rawKey)
						val, verr := url.QueryUnescape(rawVal)
						if kerr != nil || verr != nil {
							ok = false
							break
						}
						if emitted {
							out += "&"
						} else {
							out += "?"
						}
						out += url.QueryEscape(key) + "=" + url.QueryEscape(val)
						emitted = true
					}
				}
				if ok {
					if withFragment && fragment != "" {
						out += "#" + url.PathEscape(fragment)
					}
					target = out
				}
			}
		}
	}
	http.Redirect(s.w, s.r, target, http.StatusFound)
}

func hasUnsafeRedirectChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c == 0x7f || c == '\\' {
			return true
		}
	}
	return false
}

func (a *App) isStaticPath(path string) bool {
	return strings.HasPrefix(path, "/assets/") || strings.HasPrefix(path, "/uploads/") ||
		strings.HasPrefix(path, "/themes/") || strings.HasPrefix(path, "/plugins/")
}

// serveStatic 只读输出本地静态资源，拒绝隐藏文件、目录列举与任何脚本执行。
func (a *App) serveStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	raw := r.URL.Path
	if strings.ContainsAny(raw, "\\\x00") || strings.Contains(raw, "..") {
		http.NotFound(w, r)
		return
	}
	rel := strings.TrimPrefix(raw, "/")
	segments := strings.Split(rel, "/")
	for _, seg := range segments {
		if seg == "" || strings.HasPrefix(seg, ".") {
			http.NotFound(w, r)
			return
		}
	}
	var base string
	var sub string
	switch {
	case strings.HasPrefix(raw, "/assets/"):
		base, sub = a.cfg.AssetDir, strings.TrimPrefix(raw, "/assets/")
	case strings.HasPrefix(raw, "/uploads/"):
		base, sub = a.cfg.UploadDir, strings.TrimPrefix(raw, "/uploads/")
	case strings.HasPrefix(raw, "/plugins/"):
		// 仅插件自有静态资源；L1 模块页面通过内核渲染。
		if len(segments) < 4 || segments[2] != "assets" {
			http.NotFound(w, r)
			return
		}
		base, sub = a.cfg.PluginDir, strings.TrimPrefix(raw, "/plugins/")
	case strings.HasPrefix(raw, "/themes/"):
		if len(segments) < 4 || segments[2] != "assets" {
			http.NotFound(w, r)
			return
		}
		base, sub = a.cfg.ThemeDir, strings.TrimPrefix(raw, "/themes/")
	default:
		http.NotFound(w, r)
		return
	}
	sub = filepath.FromSlash(sub)
	root, err := os.OpenRoot(base)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = root.Close() }()
	info, err := root.Stat(sub)
	if err != nil || info.IsDir() || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	absBase, err1 := filepath.Abs(base)
	absFull, err2 := filepath.Abs(filepath.Join(absBase, sub))
	if err1 != nil || err2 != nil {
		http.NotFound(w, r)
		return
	}
	relPath, err := filepath.Rel(absBase, absFull)
	if err != nil || !filepath.IsLocal(relPath) {
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(raw, "/uploads/") {
		ext := strings.ToLower(filepath.Ext(relPath))
		if ext != ".jpg" && ext != ".jpeg" && ext != ".png" && ext != ".webp" && ext != ".gif" && ext != ".svg" {
			http.NotFound(w, r)
			return
		}
		if ext == ".svg" {
			// 用户头像/站点默认图可由内核资源提供；上传目录不接受可嵌入脚本的 SVG。
			http.NotFound(w, r)
			return
		}
	}
	// 静态资源内容哈希/版本参数已由 URL 控制，允许较短的浏览器缓存。
	w.Header().Set("Cache-Control", "public, max-age=3600")
	http.ServeFileFS(w, r, root.FS(), filepath.ToSlash(relPath))
}
