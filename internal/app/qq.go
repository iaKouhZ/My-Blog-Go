package app

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"myblog/internal/hook"
	"myblog/internal/store"
)

const (
	qqAuthURL     = "https://graph.qq.com/oauth2.0/authorize"
	qqGrantURL    = "https://graph.qq.com/oauth2.0/token"
	qqOpenIDURL   = "https://graph.qq.com/oauth2.0/me"
	qqUserInfoURL = "https://graph.qq.com/user/get_user_info"
	qqStateTTL    = 600
)

var qqDomainPattern = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:\d{1,5})?(/[A-Za-z0-9/._-]*)?$`)

func (s *reqState) qqConfig() (appid, appkey, domain string) {
	return strings.TrimSpace(s.pluginOption("qq-login", "appid", "")),
		strings.TrimSpace(s.pluginOption("qq-login", "appkey", "")),
		strings.TrimRight(strings.TrimSpace(s.pluginOption("qq-login", "domain", "")), "/")
}

func (s *reqState) qqConfigured() bool {
	id, key, domain := s.qqConfig()
	return id != "" && key != "" && domain != ""
}

func normalizeQQDomain(input string) (string, bool) {
	value := strings.TrimSpace(input)
	if value == "" {
		return "", true
	}
	if !regexp.MustCompile(`(?i)^https?://`).MatchString(value) {
		value = "https://" + value
	}
	if !qqDomainPattern.MatchString(value) {
		return "", false
	}
	return strings.TrimRight(value, "/"), true
}

func (s *reqState) qqSecret() (string, error) {
	// 环境变量注入的密钥优先，且不再读取/生成/写库持久化值。
	if secret, ok := s.app.pluginEnvSecret("qq-login", "secret"); ok {
		return secret, nil
	}
	if secret := s.pluginOption("qq-login", "secret", ""); secret != "" {
		return secret, nil
	}
	secret := ""
	err := s.app.db.WithLock(s.ctx, "qq_login_secret", 5, func() error {
		stored, err := s.app.GetOption(s.ctx, "plugin_qq-login_secret", "")
		if err != nil {
			return err
		}
		if stored != "" {
			secret = stored
			return nil
		}
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return err
		}
		secret = hex.EncodeToString(buf)
		return s.app.SetOption(s.ctx, "plugin_qq-login_secret", secret)
	})
	if err != nil {
		return "", err
	}
	s.opts["plugin_qq-login_secret"] = secret
	return secret, nil
}

func (s *reqState) qqFrontURL(path string) string {
	return s.app.urlFor(s, "custom", map[string]any{"path": path})
}

func (s *reqState) qqCallbackURL() string {
	_, _, domain := s.qqConfig()
	return domain + s.qqFrontURL("qqlogin-callback")
}

func (s *reqState) qqStartURL() string {
	_, _, domain := s.qqConfig()
	return domain + s.qqFrontURL("qqlogin/start")
}

type qqState struct {
	Nonce  string `json:"nonce"`
	Action string `json:"action"`
	At     int64  `json:"at"`
	UID    uint64 `json:"uid,omitempty"`
	PwdFP  string `json:"pwd_fp,omitempty"`
}

type qqPending struct {
	Action   string `json:"action"`
	OpenID   string `json:"openid"`
	Nickname string `json:"nickname"`
	UID      uint64 `json:"uid,omitempty"`
	PwdFP    string `json:"pwd_fp,omitempty"`
	At       int64  `json:"at"`
}

func hmacHex(key, payload string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *reqState) qqAuthURL(action string) (string, error) {
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return "", err
	}
	nonce := hex.EncodeToString(nonceBytes)
	st := qqState{Nonce: nonce, Action: action, At: time.Now().Unix()}
	if action == "bind" {
		u := s.currentUser()
		if u == nil {
			return "", errors.New("binding requires authentication")
		}
		st.UID = u.ID
		st.PwdFP = passwordFingerprint(u.Password)
	}
	raw, _ := json.Marshal(st)
	s.setExtra("qq_login_state", string(raw))
	secret, err := s.qqSecret()
	if err != nil {
		return "", err
	}
	sig := hmacHex(secret, nonce+"|"+action)
	appid, _, _ := s.qqConfig()
	params := url.Values{}
	params.Set("response_type", "code")
	params.Set("client_id", appid)
	params.Set("redirect_uri", s.qqCallbackURL())
	params.Set("state", nonce+"."+sig)
	params.Set("scope", "get_user_info")
	return qqAuthURL + "?" + params.Encode(), nil
}

// verifyQQState 校验签名、会话随机数、动作、有效期与绑定身份；通过后立即消费 state。
func (s *reqState) verifyQQState(raw, secret string) (action, reason string) {
	reason = "malformed"
	dot := strings.IndexByte(raw, '.')
	if dot <= 0 || dot >= len(raw)-1 {
		return "", reason
	}
	nonce, sig := raw[:dot], raw[dot+1:]
	for _, candidate := range []string{"login", "bind"} {
		expected := hmacHex(secret, nonce+"|"+candidate)
		if subtleCompare(expected, sig) {
			action = candidate
			break
		}
	}
	if action == "" {
		return "", "signature_invalid"
	}
	rawLocal := s.extra("qq_login_state", "")
	if rawLocal == "" {
		return "", "session_missing"
	}
	var local qqState
	if json.Unmarshal([]byte(rawLocal), &local) != nil {
		return "", "session_missing"
	}
	if !subtleCompare(local.Nonce, nonce) {
		return "", "nonce_mismatch"
	}
	if local.Action != action {
		return "", "action_mismatch"
	}
	now := time.Now().Unix()
	if local.At > now || now-local.At > qqStateTTL {
		return "", "expired"
	}
	if action == "bind" {
		u := s.currentUser()
		if u == nil || local.UID == 0 || local.UID != u.ID || local.PwdFP == "" || !subtleCompare(local.PwdFP, passwordFingerprint(u.Password)) {
			return "", "identity_changed"
		}
	}
	s.setExtra("qq_login_state", "")
	return action, ""
}

func (a *App) qqHTTPGet(ctx context.Context, rawURL string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" {
		return nil, errors.New("invalid upstream URL")
	}
	if strings.ToLower(u.Hostname()) != "graph.qq.com" {
		return nil, errors.New("untrusted upstream host")
	}
	var target string
	switch u.Path {
	case "/oauth2.0/token":
		target = qqGrantURL
	case "/oauth2.0/me":
		target = qqOpenIDURL
	case "/user/get_user_info":
		target = qqUserInfoURL
	default:
		return nil, errors.New("untrusted upstream path")
	}
	client := a.qqHTTP
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	c := *client
	// 不跟随重定向，防止上游或中间层将请求转往目标外地址。
	c.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("upstream redirect not allowed")
	}
	// 目标地址固定为白名单官方端点，查询串单独挂载，避免主机/协议被改写。
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.URL.RawQuery = u.RawQuery
	req.Header.Set("User-Agent", "my-blog/1.0 qq-login module")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("upstream status")
	}
	return body, nil
}

func stripQQJSONP(body string) string {
	if i := strings.Index(body, "callback("); i >= 0 {
		left := strings.IndexByte(body, '(')
		right := strings.LastIndexByte(body, ')')
		if left >= 0 && right > left {
			return strings.TrimSpace(body[left+1 : right])
		}
	}
	return strings.TrimSpace(body)
}

func (s *reqState) qqGetToken(code string) (string, bool) {
	appid, appkey, _ := s.qqConfig()
	params := url.Values{}
	params.Set("grant_type", "authorization_code")
	params.Set("client_id", appid)
	params.Set("client_secret", appkey)
	params.Set("code", code)
	params.Set("redirect_uri", s.qqCallbackURL())
	body, err := s.app.qqHTTPGet(s.ctx, qqGrantURL+"?"+params.Encode())
	if err != nil {
		return "", false
	}
	inner := stripQQJSONP(string(body))
	var errObj map[string]any
	if json.Unmarshal([]byte(inner), &errObj) == nil && fmtAny(errObj["error"]) != "" {
		s.audit("plugin", "qq-login.token", "fail", map[string]any{"result": "fail", "reason": "api_error"})
		return "", false
	}
	parsed, err := url.ParseQuery(inner)
	if err != nil {
		return "", false
	}
	token := parsed.Get("access_token")
	return token, token != ""
}

func fmtAny(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func (s *reqState) qqGetOpenID(token string) (string, bool) {
	body, err := s.app.qqHTTPGet(s.ctx, qqOpenIDURL+"?access_token="+url.QueryEscape(token))
	if err != nil {
		return "", false
	}
	var data map[string]any
	if json.Unmarshal([]byte(stripQQJSONP(string(body))), &data) != nil || fmtAny(data["error"]) != "" {
		return "", false
	}
	openid := fmtAny(data["openid"])
	return openid, openid != ""
}

func (s *reqState) qqGetNickname(token, openid string) string {
	appid, _, _ := s.qqConfig()
	params := url.Values{}
	params.Set("access_token", token)
	params.Set("oauth_consumer_key", appid)
	params.Set("openid", openid)
	params.Set("format", "json")
	body, err := s.app.qqHTTPGet(s.ctx, qqUserInfoURL+"?"+params.Encode())
	if err != nil {
		return ""
	}
	var data map[string]any
	if json.Unmarshal(body, &data) != nil {
		return ""
	}
	if ret, ok := data["ret"].(float64); !ok || int(ret) != 0 {
		return ""
	}
	nickname := fmtAny(data["nickname"])
	if utf8.RuneCountInString(nickname) > 64 {
		nickname = string([]rune(nickname)[:64])
	}
	return nickname
}

func (s *reqState) qqUserByOpenID(openid string) (uint64, error) {
	row, err := s.app.db.Query("plugin_data").Where("plugin", "=", "qq-login").Where("scope", "=", "user").Where("data_key", "=", "qq_openid").Where("data_value", "=", openid).First(s.ctx, "user_id")
	if err != nil {
		return 0, err
	}
	if row == nil {
		return 0, nil
	}
	return rowUint64(row, "user_id"), nil
}

// registerQQHooks 注册登录页入口与后台资料卡；输出经 html/template 信任边界前的显式转义。
func (a *App) registerQQHooks(owner string) {
	a.attachHook(owner, "auth_form_footer", 10, hook.FailOpen, func(ctx context.Context, args ...any) (any, error) {
		s := stateFromContext(ctx)
		if s == nil || len(args) < 1 || args[0] != "login" || !s.qqConfigured() {
			return nil, nil
		}
		start := s.qqStartURL()
		icon := a.assetURL("admin/qq-icon.png")
		appendHookOutput(ctx, owner, `<p style="text-align:center;margin:18px 0 4px"><a href="`+html.EscapeString(start)+`" rel="nofollow" title="QQ 登录"><img src="`+html.EscapeString(icon)+`" alt="QQ 登录" style="width:40px;height:40px;vertical-align:middle"></a></p>`)
		return nil, nil
	})
	a.attachHook(owner, "profile_cards", 10, hook.FailOpen, func(ctx context.Context, args ...any) (any, error) {
		s := stateFromContext(ctx)
		u := s.currentUser()
		if s == nil || u == nil || !s.qqConfigured() {
			return nil, nil
		}
		openid, err := a.pluginDataGet(s.ctx, "qq-login", "user", u.ID, "qq_openid")
		if err != nil {
			return nil, err
		}
		nickname := ""
		if openid != "" {
			nickname, _ = a.pluginDataGet(s.ctx, "qq-login", "user", u.ID, "qq_nickname")
		}
		var b strings.Builder
		b.WriteString(`<div class="card qq-binding-card"><h3>QQ 账号绑定</h3>`)
		if openid != "" {
			b.WriteString(`<p>已绑定`)
			if nickname != "" {
				b.WriteString(`（` + html.EscapeString(nickname) + `）`)
			}
			b.WriteString(`</p>`)
			b.WriteString(qqBindingForm(s, "qqlogin/unbind", "解除绑定"))
			b.WriteString(qqBindingForm(s, "qqlogin/bind", "换绑 QQ"))
			b.WriteString(`<p class="tip">绑定后可在登录页点击 QQ 图标直接登录；一个 QQ 只能绑定一个账号，换绑将自动替换原绑定。</p>`)
		} else {
			b.WriteString(`<p>未绑定</p>`)
			b.WriteString(qqBindingForm(s, "qqlogin/bind", "绑定 QQ"))
			b.WriteString(`<p class="tip">绑定后可在登录页点击 QQ 图标直接登录，无需输入账号密码。</p>`)
		}
		b.WriteString(`</div>`)
		appendHookOutput(ctx, owner, b.String())
		return nil, nil
	})
}

func qqBindingForm(s *reqState, path, label string) string {
	action := s.qqFrontURL(path)
	id := "qq-login-password-" + strings.TrimPrefix(path, "qqlogin/")
	return `<form method="post" action="` + html.EscapeString(action) + `" class="layui-form v-form">` + string(csrfField(s)) +
		`<div class="layui-form-item"><label class="v-label" for="` + html.EscapeString(id) + `">` + html.EscapeString(s.adminT("admin.profile.current_pwd")) + `</label>` +
		`<input type="password" id="` + html.EscapeString(id) + `" name="current_password" autocomplete="current-password" required class="layui-input"></div>` +
		`<button class="layui-btn" type="submit">` + html.EscapeString(label) + `</button></form>`
}

// handleCustomRoute 处理已启用 L1 模块认领的前台自定义路径。
func (a *App) handleCustomRoute(s *reqState, path string) bool {
	switch path {
	case "qqlogin/start", "qqlogin-callback", "qqlogin/complete", "qqlogin/bind", "qqlogin/unbind":
		if !s.isPluginActive("qq-login") {
			return false
		}
		switch path {
		case "qqlogin/start":
			a.qqHandleStart(s)
		case "qqlogin-callback":
			a.qqHandleCallback(s)
		case "qqlogin/complete":
			a.qqHandleComplete(s)
		case "qqlogin/bind":
			a.qqHandleBind(s)
		case "qqlogin/unbind":
			a.qqHandleUnbind(s)
		}
		return true
	}
	return false
}

func (a *App) qqHandleStart(s *reqState) {
	if s.r.Method != http.MethodGet {
		s.w.Header().Set("Allow", "GET")
		http.Error(s.w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	s.w.Header().Set("Cache-Control", "no-store, private, max-age=0")
	if !s.qqConfigured() || s.currentUser() != nil {
		s.redirect(a.urlFor(s, "home", nil))
		return
	}
	if !a.rateAllowIP(s.ctx, "qq_start", clientIP(s.r, s.opts), 10) {
		s.w.Header().Set("Retry-After", "60")
		http.Error(s.w, authMessage("throttled"), http.StatusTooManyRequests)
		return
	}
	authURL, err := s.qqAuthURL("login")
	if err != nil {
		a.logError("qq authorization URL failed", err)
		s.flashSet("error", "QQ 登录暂时不可用，请稍后再试")
		s.redirect(a.urlFor(s, "login", nil))
		return
	}
	s.redirect(authURL)
}

// qqHandleCallback 是 OAuth 提供方重定向的只读入口：只交换身份并写入一次性待确认状态，
// 真正的登录/绑定必须在随后同源页面提交的 POST（CSRF 保护）中完成。
func (a *App) qqHandleCallback(s *reqState) {
	if s.r.Method != http.MethodGet {
		s.w.Header().Set("Allow", "GET")
		http.Error(s.w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.qqConfigured() {
		s.redirect(a.urlFor(s, "home", nil))
		return
	}
	loginURL := a.urlFor(s, "login", nil)
	if !a.rateAllowIP(s.ctx, "qq_callback", clientIP(s.r, s.opts), 10) {
		s.audit("plugin", "qq-login.callback", "fail", map[string]any{"result": "fail", "reason": "rate_limited"})
		s.flashSet("error", "操作过于频繁，请稍后再试")
		s.redirect(loginURL)
		return
	}
	code := s.inputText("code", "", 256, fromGet)
	rawState := s.inputText("state", "", 256, fromGet)
	if code == "" || rawState == "" {
		s.flashSet("error", "回调参数缺失，请从登录页重新发起 QQ 登录")
		s.redirect(loginURL)
		return
	}
	secret, err := s.qqSecret()
	if err != nil {
		a.logError("qq state secret unavailable", err)
		s.flashSet("error", "QQ 登录暂时不可用，请稍后再试")
		s.redirect(loginURL)
		return
	}
	action, reason := s.verifyQQState(rawState, secret)
	if action == "" {
		s.audit("plugin", "qq-login.callback", "fail", map[string]any{"result": "fail", "reason": "state_invalid", "state_reason": reason})
		s.flashSet("error", "安全校验未通过，请从登录页重新发起 QQ 登录")
		s.redirect(loginURL)
		return
	}
	profileURL := a.adminURL("profile")
	failureURL := loginURL
	if action == "bind" {
		failureURL = profileURL
	}
	token, ok := s.qqGetToken(code)
	if !ok {
		s.flashSet("error", "QQ 授权失败，请重试")
		s.redirect(failureURL)
		return
	}
	openid, ok := s.qqGetOpenID(token)
	if !ok {
		s.flashSet("error", "获取 QQ 身份失败，请重试")
		s.redirect(failureURL)
		return
	}
	nickname := s.qqGetNickname(token, openid)
	pending := qqPending{Action: action, OpenID: openid, Nickname: nickname, At: time.Now().Unix()}
	if action == "bind" {
		if u := s.currentUser(); u != nil {
			pending.UID = u.ID
			pending.PwdFP = passwordFingerprint(u.Password)
		}
	}
	rawPending, _ := json.Marshal(pending)
	s.setExtra("qq_pending", string(rawPending))
	// 渲染同源自动提交表单，让状态变更落在受 CSRF 保护的 POST。
	tokenCSRF := html.EscapeString(s.csrfToken())
	complete := html.EscapeString(a.urlFor(s, "custom", map[string]any{"path": "qqlogin/complete"}))
	s.w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = s.w.Write([]byte(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>QQ 登录</title></head><body><form id="qq-complete-form" method="post" action="` + complete + `"><input type="hidden" name="_csrf" value="` + tokenCSRF + `"><noscript><button type="submit">继续完成 QQ 授权</button></noscript></form><script>document.getElementById("qq-complete-form").submit();</script></body></html>`))
}

func (a *App) qqHandleComplete(s *reqState) {
	if s.r.Method != http.MethodPost {
		s.redirect(a.urlFor(s, "login", nil))
		return
	}
	raw := s.extra("qq_pending", "")
	s.setExtra("qq_pending", "")
	if raw == "" {
		s.flashSet("error", "授权会话已失效，请重新发起 QQ 登录")
		s.redirect(a.urlFor(s, "login", nil))
		return
	}
	var pending qqPending
	now := time.Now().Unix()
	if json.Unmarshal([]byte(raw), &pending) != nil || pending.OpenID == "" || pending.At > now || now-pending.At > qqStateTTL || (pending.Action != "login" && pending.Action != "bind") {
		s.flashSet("error", "授权会话已失效，请重新发起 QQ 登录")
		s.redirect(a.urlFor(s, "login", nil))
		return
	}
	if pending.Action == "bind" {
		u := s.currentUser()
		if u == nil || u.ID != pending.UID || pending.PwdFP == "" || !subtleCompare(pending.PwdFP, passwordFingerprint(u.Password)) {
			s.flashSet("error", "安全校验未通过，请重新发起 QQ 绑定")
			s.redirect(a.adminURL("profile"))
			return
		}
		a.qqDoBind(s, pending.OpenID, pending.Nickname)
		return
	}
	a.qqDoLogin(s, pending.OpenID)
}

func (a *App) qqDoBind(s *reqState, openid, nickname string) {
	profileURL := a.adminURL("profile")
	u := s.currentUser()
	if u == nil {
		s.flashSet("error", "请先登录后再绑定 QQ")
		s.redirect(a.urlFor(s, "login", nil))
		return
	}
	if !s.requireCap("edit_profile") {
		return
	}
	if s.sess.PwdExpired {
		s.audit("auth", "password.expired", "fail", map[string]any{"source": "qq.bind"})
		s.redirect(a.adminURL("profile/password"))
		return
	}
	err := a.db.WithLock(s.ctx, "qqbind-"+md5Hex(openid), 5, func() error {
		boundUID, err := s.qqUserByOpenID(openid)
		if err != nil {
			return err
		}
		if boundUID > 0 && boundUID != u.ID {
			return errQQOpenIDTaken
		}
		if err := a.pluginDataSet(s.ctx, "qq-login", "user", u.ID, "qq_openid", openid, 0); err != nil {
			return err
		}
		if nickname != "" {
			if err := a.pluginDataSet(s.ctx, "qq-login", "user", u.ID, "qq_nickname", nickname, 0); err != nil {
				return err
			}
		} else if err := a.pluginDataDelete(s.ctx, "qq-login", "user", u.ID, "qq_nickname"); err != nil {
			return err
		}
		return nil
	})
	if errors.Is(err, errQQOpenIDTaken) {
		s.audit("plugin", "qq-login.bind", "fail", map[string]any{"result": "fail", "reason": "openid_taken", "user_id": u.ID})
		s.flashSet("error", "该 QQ 已绑定其他账号，无法重复绑定")
		s.redirect(profileURL)
		return
	}
	if errors.Is(err, store.ErrLockTimeout) {
		s.audit("plugin", "qq-login.bind", "fail", map[string]any{"result": "fail", "reason": "lock_timeout", "user_id": u.ID})
		s.flashSet("error", "操作过于频繁，请稍后再试")
		s.redirect(profileURL)
		return
	}
	if err != nil {
		a.logError("qq bind failed", err)
		s.flashSet("error", "绑定失败，请稍后重试")
		s.redirect(profileURL)
		return
	}
	s.audit("user", "qq.bind", "success", map[string]any{"user_id": u.ID})
	s.flashSet("success", "QQ 绑定成功，此后可在登录页使用 QQ 图标直接登录")
	s.redirect(profileURL)
}

var errQQOpenIDTaken = errors.New("openid taken")

func (a *App) qqDoLogin(s *reqState, openid string) {
	loginURL := a.urlFor(s, "login", nil)
	uid, err := s.qqUserByOpenID(openid)
	if err != nil {
		a.logError("qq lookup binding failed", err)
		s.flashSet("error", "QQ 登录暂时不可用，请稍后再试")
		s.redirect(loginURL)
		return
	}
	if uid == 0 {
		s.audit("auth", "login.qq", "fail", map[string]any{"reason": "unbound"})
		s.flashSet("error", "该 QQ 尚未绑定本站账号：请先用账号密码登录，到后台「个人资料」绑定 QQ 后再试")
		s.redirect(loginURL)
		return
	}
	row, err := a.db.Query("users").Where("id", "=", uid).First(s.ctx)
	if err != nil {
		a.logError("qq load user failed", err)
		s.flashSet("error", "QQ 登录暂时不可用，请稍后再试")
		s.redirect(loginURL)
		return
	}
	user := userFromRow(row)
	if user == nil {
		s.audit("auth", "login.qq", "fail", map[string]any{"user_id": uid, "reason": "user_unavailable"})
		s.flashSet("error", "账号状态异常，无法登录")
		s.redirect(loginURL)
		return
	}
	if reason := inactiveAccountReason(user, a.now()); reason != "" {
		s.audit("auth", "login.qq", "fail", map[string]any{"user_id": uid, "reason": reason})
		s.flashSet("error", "账号状态异常，无法登录")
		s.redirect(loginURL)
		return
	}
	if err := s.loginUser(user); err != nil {
		a.logError("qq login session failed", err)
		s.flashSet("error", "登录失败，请稍后重试")
		s.redirect(loginURL)
		return
	}
	s.audit("auth", "login.qq", "success", map[string]any{"user_id": uid})
	s.redirect(a.urlFor(s, "home", nil))
}

func (a *App) qqConfirmBinding(s *reqState, source string) bool {
	profileURL := a.adminURL("profile")
	if s.r.Method != http.MethodPost {
		s.redirect(profileURL)
		return false
	}
	if s.currentUser() == nil {
		s.redirect(a.urlFor(s, "login", nil))
		return false
	}
	if !s.requireCap("edit_profile") {
		return false
	}
	if s.sess.PwdExpired {
		s.audit("auth", "password.expired", "fail", map[string]any{"source": source})
		s.redirect(a.adminURL("profile/password"))
		return false
	}
	if !s.confirmCurrentPassword(s.postPassword("current_password", 128)) {
		s.audit("plugin", source, "fail", map[string]any{"result": "fail", "reason": "password_confirmation_failed"})
		s.flashSet("error", "请核对当前密码；连续失败将锁定密码验证，请稍后重试。")
		s.redirect(profileURL)
		return false
	}
	return true
}

func (a *App) qqHandleBind(s *reqState) {
	if !a.qqConfirmBinding(s, "qq.bind") {
		return
	}
	profileURL := a.adminURL("profile")
	if !s.qqConfigured() {
		s.redirect(profileURL)
		return
	}
	authURL, err := s.qqAuthURL("bind")
	if err != nil {
		a.logError("qq bind authorization URL failed", err)
		s.flashSet("error", "操作过于频繁，请稍后再试")
		s.redirect(profileURL)
		return
	}
	s.redirect(authURL)
}

func (a *App) qqHandleUnbind(s *reqState) {
	if !a.qqConfirmBinding(s, "qq.unbind") {
		return
	}
	profileURL := a.adminURL("profile")
	u := s.currentUser()
	if u == nil {
		s.redirect(a.urlFor(s, "login", nil))
		return
	}
	if err := a.pluginDataDelete(s.ctx, "qq-login", "user", u.ID, "qq_openid"); err != nil {
		a.logError("qq unbind failed", err)
		s.flashSet("error", "解除绑定失败，请稍后重试")
		s.redirect(profileURL)
		return
	}
	_ = a.pluginDataDelete(s.ctx, "qq-login", "user", u.ID, "qq_nickname")
	s.audit("user", "qq.unbind", "success", map[string]any{"user_id": u.ID})
	s.flashSet("success", "已解除 QQ 绑定")
	s.redirect(profileURL)
}
