package app

import (
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"myblog/internal/store"
)

var (
	homePagePattern  = regexp.MustCompile(`^page/(\d+)$`)
	postRoutePattern = regexp.MustCompile(`^post/([a-z0-9][a-z0-9-]*)\.html$`)
	pageRoutePattern = regexp.MustCompile(`^page/([a-z0-9][a-z0-9-]*)\.html$`)
	categoryPattern  = regexp.MustCompile(`^category/([a-z0-9][a-z0-9-]*)(?:/page/(\d+))?$`)
	authorPattern    = regexp.MustCompile(`^author/(\d+)(?:/page/(\d+))?$`)
)

func atoiDefault(raw string, fallback int) int {
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	if n < 1 {
		return 1
	}
	return n
}

func (a *App) handleFrontPageOrListing(s *reqState, routePath string) {
	if m := pageRoutePattern.FindStringSubmatch(routePath); len(m) == 2 {
		a.handleFrontSinglePage(s, m[1])
		return
	}
	if m := homePagePattern.FindStringSubmatch(routePath); len(m) == 2 {
		a.handleFrontListing(s, "home", atoiDefault(m[1], 1))
		return
	}
	a.handleNotFound(s)
}

func (a *App) handleFrontListing(s *reqState, route string, page int) {
	s.ensureFrontLocale()
	res, err := s.postsPage(page, nil, "")
	if err != nil {
		a.logError("load posts failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	posts := s.app.applyFrontPosts(res.Posts, route)
	ctx := s.baseContext("index", "")
	ctx["posts"] = posts
	ctx["page"] = res.Page
	ctx["totalPages"] = res.TotalPages
	ctx["total"] = res.Total
	ctx["route"] = route
	ctx["routeParams"] = map[string]any{}
	s.renderPage("index", ctx)
}

func (a *App) handleFrontCategory(s *reqState, routePath string) {
	m := categoryPattern.FindStringSubmatch(routePath)
	if len(m) < 2 {
		a.handleNotFound(s)
		return
	}
	s.ensureFrontLocale()
	cat := s.categoryBySlug(m[1])
	if cat == nil {
		a.handleNotFound(s)
		return
	}
	page := 1
	if len(m) > 2 {
		page = atoiDefault(m[2], 1)
	}
	res, err := s.postsPage(page, []store.Cond{{Field: "category_id", Op: "=", Value: cat.ID}}, "")
	if err != nil {
		a.logError("load category posts failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	posts := s.app.applyFrontPosts(res.Posts, "category")
	title := s.themeT("theme.front.category_title", []any{cat.Name}, "分类："+cat.Name)
	ctx := s.baseContext("archive", title)
	ctx["posts"] = posts
	ctx["page"] = res.Page
	ctx["totalPages"] = res.TotalPages
	ctx["total"] = res.Total
	ctx["route"] = "category"
	ctx["routeParams"] = map[string]any{"slug": cat.Slug}
	ctx["subject"] = cat
	s.renderPage("archive", ctx)
}

func (a *App) handleFrontAuthor(s *reqState, routePath string) {
	m := authorPattern.FindStringSubmatch(routePath)
	if len(m) < 2 {
		a.handleNotFound(s)
		return
	}
	s.ensureFrontLocale()
	id, _ := strconv.ParseUint(m[1], 10, 64)
	row, err := a.db.Query("users").Where("id", "=", id).First(s.ctx, "id", "username", "nickname", "avatar", "signature", "is_deleted")
	if err != nil {
		a.logError("load author failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	user := userFromRow(row)
	if user == nil {
		a.handleNotFound(s)
		return
	}
	user = s.maskDeletedAuthor(user)
	page := 1
	if len(m) > 2 {
		page = atoiDefault(m[2], 1)
	}
	res, err := s.postsPage(page, []store.Cond{{Field: "author_id", Op: "=", Value: user.ID}}, "")
	if err != nil {
		a.logError("load author posts failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	posts := s.app.applyFrontPosts(res.Posts, "author")
	ctx := s.baseContext("archive", user.DisplayName())
	ctx["posts"] = posts
	ctx["page"] = res.Page
	ctx["totalPages"] = res.TotalPages
	ctx["total"] = res.Total
	ctx["route"] = "author"
	ctx["routeParams"] = map[string]any{"id": user.ID}
	ctx["subject"] = user
	s.renderPage("archive", ctx)
}

func (a *App) handleFrontSearch(s *reqState) {
	if !a.rateAllowIP(s.ctx, "search", clientIP(s.r, s.opts), 30) {
		s.tooManyRequests()
		return
	}
	s.ensureFrontLocale()
	kw := s.inputText("q", "", 50, fromGet)
	page := s.inputInt("page", 1, fromGet)
	if page < 1 {
		page = 1
	}
	posts := []*Post{}
	var total int64
	totalPages := 1
	if kw != "" {
		res, err := s.postsPage(page, nil, kw)
		if err != nil {
			a.logError("search posts failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		posts = s.app.applyFrontPosts(res.Posts, "search")
		total = res.Total
		totalPages = res.TotalPages
		page = res.Page
	}
	ctx := s.baseContext("search", s.themeT("theme.front.search_title", nil, "搜索"))
	ctx["posts"] = posts
	ctx["page"] = page
	ctx["totalPages"] = totalPages
	ctx["total"] = total
	ctx["route"] = "search"
	ctx["routeParams"] = map[string]any{"q": kw}
	ctx["kw"] = kw
	s.renderPage("search", ctx)
}

func (a *App) handleFrontPost(s *reqState, routePath string) {
	m := postRoutePattern.FindStringSubmatch(routePath)
	if len(m) != 2 {
		a.handleNotFound(s)
		return
	}
	key := m[1]
	s.ensureFrontLocale()
	q := a.db.Query("posts")
	if isDigits(key) {
		id, _ := strconv.ParseUint(key, 10, 64)
		q.Where("id", "=", id)
	} else {
		q.Where("slug", "=", key)
	}
	row, err := q.First(s.ctx)
	if err != nil {
		a.logError("load post failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	post := postFromRow(row)
	if post == nil || post.Status == "trash" {
		a.handleNotFound(s)
		return
	}
	if post.Status != "published" {
		u := s.currentUser()
		if !s.isAdmin() && !(u != nil && u.ID == post.AuthorID) {
			a.handleNotFound(s)
			return
		}
	}
	if _, err := a.db.Query("posts").Where("id", "=", post.ID).Increment(s.ctx, "views", 1); err != nil {
		a.logError("increment post views failed", err)
	} else {
		post.Views++
	}
	authorRow, err := a.db.Query("users").Where("id", "=", post.AuthorID).First(s.ctx, "id", "username", "nickname", "avatar", "signature", "is_deleted")
	if err != nil {
		a.logError("load post author failed", err)
	}
	if author := userFromRow(authorRow); author != nil {
		post.Author = s.maskDeletedAuthor(author)
	} else {
		post.Author = &User{Nickname: s.themeT("theme.front.unknown_user", nil, "未知")}
	}
	post.Category = s.categoryByID(post.CategoryID)
	state := s.commentAreaState(post)
	var comments []*Comment
	var commentTotal int64
	commentPage, commentPages := 1, 1
	if state.List {
		uid := uint64(0)
		if u := s.currentUser(); u != nil {
			uid = u.ID
		}
		cr, err := s.commentsPage(post.ID, uid, s.inputInt("comment_page", 1, fromGet))
		if err != nil {
			a.logError("load comments failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		comments, commentTotal, commentPage, commentPages = cr.Comments, cr.Total, cr.Page, cr.Pages
	}
	s.w.Header().Set("Content-Security-Policy", s.cspHeader())
	editCommentID := uint64(0)
	if s.currentUser() != nil && state.Actions {
		if raw := s.inputInt("edit_comment", 0, fromGet); raw > 0 {
			editCommentID = uint64(raw)
		}
	}
	threads := buildCommentThreads(comments)
	s.renderPostID = post.ID
	ctx := s.baseContext("single", post.Title)
	ctx["post"] = post
	ctx["comments"] = comments
	ctx["commentThreads"] = threads
	ctx["commentTotal"] = commentTotal
	ctx["commentPage"] = commentPage
	ctx["commentTotalPages"] = commentPages
	ctx["editCommentId"] = editCommentID
	ctx["commentArea"] = state.mapValue()
	ctx["postUrl"] = a.urlFor(s, "post", map[string]any{"slug": post.Slug, "id": post.ID})
	s.renderPage("single", ctx)
}

type commentThread struct {
	Comment  *Comment
	Children []*Comment
}

func buildCommentThreads(comments []*Comment) []commentThread {
	pageIDs := make(map[uint64]bool, len(comments))
	for _, c := range comments {
		pageIDs[c.ID] = true
	}
	threads := make([]commentThread, 0, len(comments))
	index := map[uint64]int{}
	for _, c := range comments {
		if c.ParentID == 0 || !pageIDs[c.ParentID] {
			index[c.ID] = len(threads)
			threads = append(threads, commentThread{Comment: c})
		}
	}
	for _, c := range comments {
		if c.ParentID != 0 && pageIDs[c.ParentID] {
			if idx, ok := index[c.ParentID]; ok {
				threads[idx].Children = append(threads[idx].Children, c)
			}
		}
	}
	return threads
}

func (a *App) handleFrontSinglePage(s *reqState, key string) {
	s.ensureFrontLocale()
	q := a.db.Query("posts").Where("is_page", "=", 1).Where("status", "=", "published")
	if isDigits(key) {
		id, _ := strconv.ParseUint(key, 10, 64)
		q.Where("id", "=", id)
	} else {
		q.Where("slug", "=", key)
	}
	row, err := q.First(s.ctx)
	if err != nil {
		a.logError("load page failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	post := postFromRow(row)
	if post == nil {
		a.handleNotFound(s)
		return
	}
	s.w.Header().Set("Content-Security-Policy", s.cspHeader())
	s.renderPostID = post.ID
	ctx := s.baseContext("page", post.Title)
	ctx["post"] = post
	s.renderPage("page", ctx)
}

func (a *App) handleFrontLogin(s *reqState) {
	if s.currentUser() != nil {
		s.redirect(a.adminURL(""))
		return
	}
	s.ensureFrontLocale()
	errorText := ""
	account := ""
	if s.r.Method == http.MethodPost {
		account = s.inputText("account", "", 128, fromPost)
		password := s.postPassword("password", 128)
		if account == "" || password == "" {
			errorText = s.themeT("theme.front.login_empty", nil, "请输入账号和密码")
		} else {
			result := s.attemptLogin(account, password)
			if result.OK {
				s.redirect(a.adminURL(""))
				return
			}
			errorText = s.themeT("theme.front.auth."+result.Code, result.Args, result.Msg)
		}
	}
	ctx := s.baseContext("login", s.themeT("theme.front.login_title", nil, "登录"))
	ctx["error"] = errorText
	ctx["account"] = account
	s.renderPage("login", ctx)
}

func (a *App) handleFrontRegister(s *reqState) {
	if s.opt("register_disabled", "0") == "1" {
		s.ensureFrontLocale()
		s.flashSet("error", s.themeT("theme.front.register_closed", nil, "本站已关闭公开注册，如需账号请联系管理员"))
		s.redirect(a.urlFor(s, "login", nil))
		return
	}
	if s.currentUser() != nil {
		s.redirect(a.adminURL(""))
		return
	}
	s.ensureFrontLocale()
	emailEnabled := s.verifyProvider("email") != ""
	smsEnabled := s.verifyProvider("sms") != ""
	errorText := ""
	old := map[string]string{"username": "", "nickname": "", "email": "", "phone": ""}
	if s.r.Method == http.MethodPost {
		if !a.rateAllowIP(s.ctx, "register", clientIP(s.r, s.opts), 10) {
			errorText = s.themeT("theme.front.throttled", nil, "操作过于频繁，请稍后再试")
		} else {
			username := s.inputText("username", "", 32, fromPost)
			nickname := s.inputText("nickname", "", 64, fromPost)
			email := s.inputEmail("email", "", fromPost)
			phone := s.inputPhone("phone", "", fromPost)
			password := s.postPassword("password", 128)
			password2 := s.postPassword("password2", 128)
			old = map[string]string{"username": username, "nickname": nickname, "email": email, "phone": phone}
			errorText = a.registerValidateAndCreate(s, username, nickname, email, phone, password, password2, emailEnabled, smsEnabled)
			if errorText == "" {
				return
			}
		}
	}
	ctx := s.baseContext("register", s.themeT("theme.front.register_title", nil, "注册"))
	ctx["error"] = errorText
	ctx["old"] = old
	ctx["emailEnabled"] = emailEnabled
	ctx["smsEnabled"] = smsEnabled
	s.renderPage("register", ctx)
}

// registerValidateAndCreate 返回空串表示成功并已写闪存跳转；否则返回展示错误。
func (a *App) registerValidateAndCreate(s *reqState, username, nickname, email, phone, password, password2 string, emailEnabled, smsEnabled bool) string {
	if !usernamePattern.MatchString(username) {
		return s.themeT("theme.front.username_invalid", nil, "用户名为 3-32 位字母、数字或下划线")
	}
	checkTaken := func(field, value string) (bool, error) {
		if value == "" {
			return false, nil
		}
		v, err := a.db.Query("users").Where(field, "=", value).Value(s.ctx, "id")
		return v != nil, err
	}
	for _, chk := range []struct {
		field, val, msg, def string
	}{{"username", username, "username_taken", "用户名已被占用"}, {"email", email, "email_taken", "邮箱已被注册"}, {"phone", phone, "phone_taken", "该手机号已被注册"}} {
		taken, err := checkTaken(chk.field, chk.val)
		if err != nil {
			a.logError("registration uniqueness check failed", err)
			return s.themeT("theme.front.throttled", nil, "操作过于频繁，请稍后再试")
		}
		if taken {
			return s.themeT("theme.front."+chk.msg, nil, chk.def)
		}
	}
	if password != password2 {
		return s.themeT("theme.front.password_mismatch", nil, "两次输入的密码不一致")
	}
	if code := a.validatePasswordCode(password, username); code != "" {
		return s.themeT("theme.front.auth."+code, nil, authMessage(code))
	}
	if emailEnabled {
		code := s.inputText("email_code", "", 7, fromPost)
		if email == "" || !a.verifyConsume(s, "register", email, code, "email") {
			return s.themeT("theme.front.email_code_invalid", nil, "邮箱验证码错误或已过期")
		}
	}
	if smsEnabled {
		if phone == "" {
			return s.themeT("theme.front.phone_required", nil, "请输入手机号")
		}
		code := s.inputText("sms_code", "", 7, fromPost)
		if !a.verifyConsume(s, "register", phone, code, "sms") {
			return s.themeT("theme.front.sms_code_invalid", nil, "短信验证码错误或已过期")
		}
	}
	hash, err := hashPassword(password)
	if err != nil {
		a.logError("password hash failed", err)
		return s.themeT("theme.front.throttled", nil, "操作过于频繁，请稍后再试")
	}
	if nickname == "" {
		nickname = username
	}
	now := a.now()
	data := map[string]any{
		"username": username, "nickname": nickname, "password": hash,
		"email": normalizeEmailValue(email), "phone": phone, "avatar": "", "role": "user", "status": 1,
		"is_banned": 0, "is_deleted": 0,
		"password_changed_at": now, "login_fail": 0, "locked_until": nil, "created_at": now,
	}
	id, err := a.writeUser(s.ctx, nil, false, 0, data)
	if err != nil {
		field := conflictField(err)
		keys := map[string]string{"username": "username_taken", "email": "email_taken", "phone": "phone_taken"}
		key, ok := keys[field]
		if !ok {
			key = "throttled"
		}
		s.auditGuest("user", "user.register", "fail", map[string]any{"reason": field})
		if field == "internal" {
			a.logError("registration write failed", err)
		}
		defs := map[string]string{"username_taken": "用户名已被占用", "email_taken": "邮箱已被注册", "phone_taken": "该手机号已被注册", "throttled": "操作过于频繁，请稍后再试"}
		return s.themeT("theme.front."+key, nil, defs[key])
	}
	s.auditGuest("user", "user.register", "success", map[string]any{"user_id": id, "username": username})
	a.doAction(s, "user_register", id, map[string]any{"username": username, "email": email, "phone": phone})
	s.flashSet("success", s.themeT("theme.front.register_success", nil, "注册成功，请登录"))
	s.redirect(a.urlFor(s, "login", nil))
	return ""
}

func (a *App) handleFrontForgot(s *reqState) {
	if s.currentUser() != nil {
		s.redirect(a.adminURL(""))
		return
	}
	s.ensureFrontLocale()
	emailEnabled := s.verifyProvider("email") != ""
	smsEnabled := s.verifyProvider("sms") != ""
	errorText, infoText, account := "", "", ""
	if !emailEnabled && !smsEnabled {
		infoText = s.themeT("theme.front.forgot_no_provider", nil, "站点未启用邮箱或短信验证插件，请联系管理员重置密码。")
	} else if s.r.Method == http.MethodPost {
		if !a.rateAllowIP(s.ctx, "password_reset", clientIP(s.r, s.opts), 10) {
			s.tooManyRequests()
			return
		}
		account = s.inputText("account", "", 128, fromPost)
		code := s.inputText("code", "", 7, fromPost)
		newPassword := s.postPassword("new_password", 128)
		newPassword2 := s.postPassword("new_password2", 128)
		generic := s.themeT("theme.front.reset_generic", nil, "若账号存在且信息正确，密码将被重置")
		if newPassword != newPassword2 {
			errorText = s.themeT("theme.front.new_password_mismatch", nil, "两次输入的新密码不一致")
		} else if account == "" || newPassword == "" {
			errorText = generic
		} else if pwdCode := a.validatePasswordCode(newPassword, account); pwdCode != "" {
			errorText = s.themeT("theme.front.auth."+pwdCode, nil, authMessage(pwdCode))
		} else {
			field := "username"
			if strings.Contains(account, "@") {
				field = "email"
			}
			row, err := a.db.Query("users").Where(field, "=", account).First(s.ctx)
			if err != nil {
				a.logError("password reset user lookup failed", err)
			}
			user := userFromRow(row)
			if user == nil {
				errorText = generic
			} else {
				channel, target := s.resetDestination(user, account)
				if target == "" {
					errorText = generic
				} else if !a.verifyConsume(s, "reset", target, code, channel) {
					errorText = generic
				} else {
					result := s.changePassword(user.ID, nil, newPassword)
					if !result.OK {
						errorText = s.themeT("theme.front.auth."+result.Code, result.Args, result.Msg)
					} else {
						s.audit("auth", "password.reset", "success", map[string]any{"user_id": user.ID})
						a.doAction(s, "password_reset", user.ID)
						s.flashSet("success", s.themeT("theme.front.reset_success", nil, "密码已重置，请使用新密码登录"))
						s.redirect(a.urlFor(s, "login", nil))
						return
					}
				}
			}
		}
	}
	ctx := s.baseContext("forgot", s.themeT("theme.front.forgot_title", nil, "找回密码"))
	ctx["error"] = errorText
	ctx["info"] = infoText
	ctx["account"] = account
	ctx["emailEnabled"] = emailEnabled
	ctx["smsEnabled"] = smsEnabled
	s.renderPage("forgot", ctx)
}

func (s *reqState) tooManyRequests() {
	s.w.Header().Set("Retry-After", "60")
	s.w.Header().Set("Content-Type", "text/html; charset=utf-8")
	s.w.WriteHeader(http.StatusTooManyRequests)
	msg := html.EscapeString(s.themeT("theme.front.throttled", nil, "操作过于频繁，请稍后再试"))
	_, _ = s.w.Write([]byte(msg))
}

func (a *App) handleNotFound(s *reqState) {
	s.ensureFrontLocale()
	s.w.WriteHeader(http.StatusNotFound)
	ctx := s.baseContext("404", s.themeT("theme.front.notfound_title", nil, "页面不存在"))
	s.renderPage("404", ctx)
}

func (a *App) handleLangSwitch(s *reqState, code string) {
	s.ensureFrontLocale()
	if _, ok := s.currentLocale.Available[code]; ok {
		http.SetCookie(s.w, &http.Cookie{Name: "cb_theme_lang", Value: code, Path: a.basePath() + "/", Expires: time.Now().Add(365 * 24 * time.Hour), HttpOnly: true, Secure: isHTTPS(s.r, s.opts), SameSite: http.SameSiteLaxMode}) // #nosec G124 -- Secure 依 HTTPS 判定，HttpOnly 与 SameSite=Lax 已显式设置
	}
	back := a.urlFor(s, "home", nil)
	candidate := s.inputText("redirect", "", 255, fromGet)
	if safeLocalRedirect(a.basePath(), candidate) {
		back = candidate
	}
	s.redirect(back)
}

var safeRedirectPattern = regexp.MustCompile(`^[A-Za-z0-9/_.?=&%+\-~]+$`)

func safeLocalRedirect(base, candidate string) bool {
	if candidate == "" || !safeRedirectPattern.MatchString(candidate) || strings.Contains(candidate, "//") || strings.Contains(candidate, "..") {
		return false
	}
	prefix := base + "/"
	return strings.HasPrefix(candidate, prefix)
}
