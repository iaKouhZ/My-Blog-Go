package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"myblog/internal/store"
)

// weakPasswords 来自 PHP 版的弱口令基线；插件可经 password_blacklist 过滤器追加。
var weakPasswords = []string{
	"12345678", "123456789", "1234567890", "password", "password1", "password123",
	"qwerty123", "qwertyuiop", "qwerty1", "1qaz2wsx", "1q2w3e4r", "1q2w3e4r5t",
	"iloveyou", "admin123", "admin888", "admin1234", "admin12345", "root1234",
	"abc12345", "abcd1234", "aa123456", "a1234567", "a12345678", "123456a",
	"123456aa", "66666666", "88888888", "11111111", "00000000", "12121212",
	"woaini1314", "qazwsxedc", "zxcvbnm1", "asdfghjkl", "asdf1234", "qwer1234",
	"welcome1", "letmein1", "football", "baseball1", "superman", "batman12",
	"trustno1", "sunshine1", "princess", "starwars", "shadow12", "monkey12",
	"dragon12", "master12", "hello123", "charlie1", "donald12", "login123",
	"passw0rd", "pass1234", "test1234", "user1234", "changeme", "default1",
	"p@ssw0rd", "admin@123", "root@123", "p@ssword", "passw0rd!", "abc@1234",
	"a123456789", "aa12345678", "woaini520", "5201314520", "qwerty1!", "qwe12345",
	"zxc12345", "asd12345", "147258369", "159357456", "741852963", "987654321",
	"1234qwer", "qwer4321", "abcd@1234", "abc123456", "password!", "passwd123",
	"p4ssword", "pa55word", "passw0rd1", "admin@888", "test@123", "root12345",
	"toor1234", "administrator", "nimda123", "guest123", "demo1234", "temp1234",
	"aaaa1111", "qqqq1111", "1111qqqq", "1qazxsw2", "2wsxcde3", "1q2w3e",
	"q1w2e3r4", "r4e3w2q1", "asdfjkl;", "zxcv1234", "abcd12345", "123abc",
	"1234abcd", "qaz12345", "wsx12345", "edc12345", "aaa11111", "qq123456",
	"123321123", "11223344", "55667788", "13141314", "52052052", "770813",
	"password99", "pass12345", "p@ss1234", "pwd@1234", "secret12", "secret123",
}

var (
	upperClass   = regexp.MustCompile(`[A-Z]`)
	lowerClass   = regexp.MustCompile(`[a-z]`)
	digitClass   = regexp.MustCompile(`[0-9]`)
	specialClass = regexp.MustCompile(`[^A-Za-z0-9]`)
)

// 账号锁内包含 bcrypt 校验；给排队请求足够等待窗口，避免高并发或竞态检测器拖慢时误报限流。
const loginLockWaitSeconds = 30

// dummyPasswordHash 是预生成的 bcrypt 哈希，仅用于账号不存在时执行一次等价的校验开销，
// 使响应时间不因账号是否存在而产生可观测差异（常量本身不对应任何真实口令）。
const dummyPasswordHash = "$2a$10$8b.9elPoGcSfcXmaSuEMT.YORriVSVy1snzfgPPlzIhtZZZedIVIy" // #nosec G101 -- 仅用于不存在账号等时校验的占位 bcrypt 哈希，不对应任何真实口令

// authMessages 是服务层机器码的中文缺省；显示层可按语言包重新映射。
var authMessages = map[string]string{ // #nosec G101 -- 口令策略中文提示文案，非硬编码凭据
	"throttled":           "操作过于频繁，请稍后再试",
	"invalid_credentials": "账号或密码错误",
	"locked":              "连续失败次数过多，账号已锁定 %s 分钟",
	"login_success":       "登录成功",
	"pwd_len":             "密码长度必须为 8-64 位",
	"pwd_classes":         "密码必须包含大写字母、小写字母、数字、特殊字符中的至少三类",
	"pwd_contain_name":    "密码中不得包含用户名",
	"pwd_weak":            "密码过于简单，命中弱口令黑名单",
	"user_not_found":      "用户不存在",
	"old_password_wrong":  "原密码错误",
	"pwd_history_hit":     "新密码不能与最近 %s 次密码相同",
	"pwd_changed":         "密码修改成功",
}

func authMessage(code string, args ...any) string {
	text, ok := authMessages[code]
	if !ok {
		return code
	}
	return msgFormat(text, args...)
}

func msgFormat(text string, args ...any) string {
	if len(args) == 0 {
		return text
	}
	var out strings.Builder
	idx := 0
	for i := 0; i < len(text); {
		if text[i] == '%' && i+1 < len(text) {
			switch text[i+1] {
			case '%':
				out.WriteByte('%')
				i += 2
				continue
			case 's':
				if idx < len(args) {
					out.WriteString(toStringValue(args[idx]))
					idx++
				} else {
					out.WriteString("%s")
				}
				i += 2
				continue
			}
		}
		out.WriteByte(text[i])
		i++
	}
	return out.String()
}

func toStringValue(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	case []byte:
		return string(x)
	case nil:
		return ""
	default:
		return fmt.Sprint(x)
	}
}
func fmtUint(v uint64) string { return strconv.FormatUint(v, 10) }

// validatePasswordCode 返回机器码，空串表示通过四入口共用的口令策略。
func (a *App) validatePasswordCode(password, username string) string {
	runes := []rune(password)
	if len(runes) < 8 || len(runes) > 64 || strings.IndexByte(password, 0) >= 0 || len(password) > 72 {
		return "pwd_len"
	}
	classes := 0
	if upperClass.MatchString(password) {
		classes++
	}
	if lowerClass.MatchString(password) {
		classes++
	}
	if digitClass.MatchString(password) {
		classes++
	}
	if specialClass.MatchString(password) {
		classes++
	}
	if classes < 3 {
		return "pwd_classes"
	}
	if username != "" && strings.Contains(strings.ToLower(password), strings.ToLower(username)) {
		return "pwd_contain_name"
	}
	lower := strings.ToLower(password)
	blacklist := append([]string(nil), weakPasswords...)
	blacklist = a.applyPasswordBlacklist(blacklist)
	for _, weak := range blacklist {
		if lower == strings.ToLower(weak) {
			return "pwd_weak"
		}
	}
	return ""
}

func (a *App) applyPasswordBlacklist(in []string) []string {
	if a.bus != nil && a.bus.Has("password_blacklist") {
		result, err := a.bus.Apply(context.Background(), "password_blacklist", in)
		if err == nil {
			if list, ok := result.([]string); ok {
				return list
			}
			if list, ok := result.([]any); ok {
				out := make([]string, 0, len(list))
				for _, item := range list {
					if v, ok := item.(string); ok {
						out = append(out, v)
					}
				}
				return out
			}
		}
	}
	return in
}

func hashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

// verifyPassword 兼容存量 $2y$ 前缀：算法相同，仅归一版本标记后交给 x/crypto/bcrypt。
// bcrypt 只使用前 72 字节，超长明文先截断以复现 PHP password_verify 的存量行为。
func verifyPassword(password, hash string) bool {
	if len(password) > 72 {
		password = password[:72]
	}
	if strings.HasPrefix(hash, "$2y$") {
		hash = "$2a$" + hash[4:]
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func passwordNeedsRehash(hash string) bool {
	if strings.HasPrefix(hash, "$2y$") || strings.HasPrefix(hash, "$2b$") {
		return true
	}
	cost, err := bcrypt.Cost([]byte(hash))
	return err != nil || cost != bcrypt.DefaultCost
}

func passwordFingerprint(hash string) string {
	sum := sha256.Sum256([]byte(hash))
	return hex.EncodeToString(sum[:])
}

func capsFor(role string) map[string]bool {
	caps := map[string]bool{"read": true}
	switch role {
	case "admin":
		for _, c := range []string{"comment", "edit_profile", "edit_own_comments", "delete_own_comments", "publish_posts", "edit_posts", "edit_others_posts", "delete_posts", "moderate_posts", "moderate_comments", "manage_comments", "manage_categories", "manage_users", "manage_options", "manage_security", "manage_themes", "manage_plugins", "view_logs", "upload"} {
			caps[c] = true
		}
	case "editor":
		for _, c := range []string{"comment", "edit_profile", "edit_own_comments", "delete_own_comments", "publish_posts", "edit_posts", "edit_others_posts", "upload"} {
			caps[c] = true
		}
	case "user":
		for _, c := range []string{"comment", "edit_profile", "edit_own_comments", "delete_own_comments"} {
			caps[c] = true
		}
	}
	return caps
}

func (s *reqState) checkCap(capability string) bool {
	u := s.currentUser()
	if u == nil {
		return false
	}
	return capsFor(u.Role)[capability]
}

func (s *reqState) isAdmin() bool {
	u := s.currentUser()
	return u != nil && u.Role == "admin"
}

// currentUser 每次请求从数据库加载身份并校验状态、口令指纹与密码到期。
func (s *reqState) currentUser() *User {
	if s.loaded {
		return s.user
	}
	s.loaded = true
	if s.sess == nil || s.sess.UID == 0 {
		return nil
	}
	row, err := s.app.db.Query("users").Where("id", "=", s.sess.UID).First(s.ctx)
	if err != nil {
		s.app.logError("load current user failed", err)
		s.failed = true
		return nil
	}
	user := userFromRow(row)
	if user == nil || user.Status != 1 || user.IsBanned || user.IsDeleted {
		s.clearIdentity()
		return nil
	}
	if s.sess.PwdFP == "" || !subtleCompare(passwordFingerprint(user.Password), s.sess.PwdFP) {
		s.clearIdentity()
		return nil
	}
	s.user = user
	s.syncPasswordExpiry(user)
	return user
}

func subtleCompare(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

func (s *reqState) clearIdentity() {
	if s.sess == nil {
		return
	}
	s.sess.UID = 0
	s.sess.Role = ""
	s.sess.PwdFP = ""
	s.sess.LastActive = 0
	s.sess.PwdExpired = false
	s.sess.CSRF = ""
	s.user = nil
	s.loaded = true
}

func (s *reqState) syncPasswordExpiry(user *User) {
	if s.sess == nil {
		return
	}
	s.sess.PwdExpired = false
	// 管理员“强制下次登录改密”把 password_changed_at 写成 2000-01-01 哨兵值；
	// 这是显式操作，必须独立于“密码定期更换”开关生效，否则关闭策略时复选框失效。
	if user.PasswordChangedAt != nil && user.PasswordChangedAt.Year() <= 2000 {
		s.sess.PwdExpired = true
		return
	}
	if s.opt("pwd_expire_enabled", "0") != "1" {
		return
	}
	days := clampInt(s.optInt("pwd_expire_days", 90), 30, 365)
	if user.PasswordChangedAt == nil || !user.PasswordChangedAt.After(s.app.now().Add(-time.Duration(days)*24*time.Hour)) {
		s.sess.PwdExpired = true
	}
}

func (s *reqState) loginUser(user *User) error {
	oldID := ""
	if s.sess != nil {
		oldID = s.sess.ID
	}
	fresh, err := newBlankSession()
	if err != nil {
		return err
	}
	if oldID != "" {
		if err := s.app.sessions.Delete(s.ctx, oldID); err != nil {
			s.app.logError("delete old session before login failed", err)
		}
	}
	fresh.UID = user.ID
	fresh.Role = user.Role
	fresh.LastActive = time.Now().Unix()
	fresh.PwdFP = passwordFingerprint(user.Password)
	fresh.CSRF = ""
	s.sess = fresh
	s.user = nil
	s.loaded = false
	s.syncPasswordExpiry(user)
	httpSetSessionCookie(s.w, s.r, s.opts, fresh.ID)
	return nil
}

// httpSetSessionCookie 是薄包装，集中保证 Cookie 标记一致。
func httpSetSessionCookie(w http.ResponseWriter, r *http.Request, opts map[string]string, id string) {
	http.SetCookie(w, sessionCookieFor(r, opts, id))
}

func (s *reqState) logout() {
	if u := s.currentUser(); u != nil {
		s.audit("auth", "logout", "success", map[string]any{"user_id": u.ID})
	}
	oldID := ""
	if s.sess != nil {
		oldID = s.sess.ID
	}
	if oldID != "" {
		if err := s.app.sessions.Delete(s.ctx, oldID); err != nil {
			s.app.logError("session delete on logout failed", err)
		}
	}
	blank, err := newBlankSession()
	if err != nil {
		s.clearIdentity()
		clearSessionCookie(s.w, s.r, s.opts)
		return
	}
	s.sess = blank
	s.user = nil
	s.loaded = false
	httpSetSessionCookie(s.w, s.r, s.opts, blank.ID)
}

// LoginResult 是登录/改密服务的稳定机器码结果。
type LoginResult struct {
	OK   bool
	Code string
	Args []any
	Msg  string
}

func loginFailure(code string, args ...any) LoginResult {
	return LoginResult{Code: code, Args: args, Msg: authMessage(code, args...)}
}

// attemptLogin 完成 IP/账号限流、持久化锁定、bcrypt 校验、口令透明重哈希与审计。
func (s *reqState) attemptLogin(account, password string) LoginResult {
	ip := clientIP(s.r, s.opts)
	if !s.app.rateAllowIP(s.ctx, "login", ip, 20) {
		return loginFailure("throttled")
	}
	field := "username"
	if strings.Contains(account, "@") {
		field = "email"
	}
	row, err := s.app.db.Query("users").Where(field, "=", account).First(s.ctx)
	if err != nil {
		s.app.logError("login lookup failed", err)
		return loginFailure("invalid_credentials")
	}
	found := userFromRow(row)
	if found == nil {
		// 账号不存在时也做一次 bcrypt 校验，抹平与“账号存在但口令错误”之间的时间差。
		verifyPassword(password, dummyPasswordHash)
		s.auditGuest("auth", "login.fail", "fail", map[string]any{"account": account, "reason": "not_found"})
		return loginFailure("invalid_credentials")
	}
	if !s.app.rateAllowFor(s.ctx, "password_check", "user:"+fmtUint(found.ID), 20, 60) {
		return loginFailure("throttled")
	}
	var result LoginResult
	err = s.app.db.WithLock(s.ctx, "login_"+fmtUint(found.ID), loginLockWaitSeconds, func() error {
		freshRow, err := s.app.db.Query("users").Where("id", "=", found.ID).First(s.ctx)
		if err != nil {
			return err
		}
		fresh := userFromRow(freshRow)
		if fresh == nil {
			s.auditGuest("auth", "login.fail", "fail", map[string]any{"account": account, "reason": "not_found"})
			result = loginFailure("invalid_credentials")
			return nil
		}
		result, err = s.attemptUser(fresh, account, password, false)
		return err
	})
	if err != nil {
		s.app.logError("login transaction failed", err)
		return loginFailure("throttled")
	}
	return result
}

// equalizePasswordCheck 为不走正常口令校验分支的账号执行一次等价的 bcrypt 开销，
// 使 locked/banned/disabled/deleted 状态的响应时间与正常校验一致；结果被丢弃且不改任何状态。
func equalizePasswordCheck(password, hash string) {
	if strings.HasPrefix(hash, "$2y$") {
		hash = "$2a$" + hash[4:]
	}
	if _, err := bcrypt.Cost([]byte(hash)); err != nil {
		hash = dummyPasswordHash
	}
	verifyPassword(password, hash)
}

// inactiveAccountReason 返回非活跃账号的拒绝原因；正常可登录账号返回空串。
func inactiveAccountReason(user *User, now time.Time) string {
	if user.LockedUntil != nil && user.LockedUntil.After(now) {
		return "locked"
	}
	if user.Status != 1 {
		return "disabled"
	}
	if user.IsBanned {
		return "banned"
	}
	if user.IsDeleted {
		return "deleted"
	}
	return ""
}

func (s *reqState) rejectInactiveUser(user *User, account, password, failureAction, reason string) (LoginResult, error) {
	equalizePasswordCheck(password, user.Password)
	s.auditGuest("auth", failureAction, "fail", map[string]any{"account": account, "reason": reason})
	return loginFailure("invalid_credentials"), nil
}

func (s *reqState) attemptUser(user *User, account, password string, confirmation bool) (LoginResult, error) {
	failureAction := "login.fail"
	if confirmation {
		failureAction = "password.confirm"
	}
	now := s.app.now()
	if reason := inactiveAccountReason(user, now); reason != "" {
		return s.rejectInactiveUser(user, account, password, failureAction, reason)
	}
	if !verifyPassword(password, user.Password) {
		maxFail := s.optInt("login_max_fail", 5)
		if maxFail < 1 {
			maxFail = 1
		}
		fail, err := s.app.db.Query("users").Where("id", "=", user.ID).Increment(s.ctx, "login_fail", 1)
		if err != nil {
			s.app.logError("login failure counter update failed", err)
			return loginFailure("invalid_credentials"), nil
		}
		if fail >= int64(maxFail) {
			lockMinutes := s.optInt("login_lock_minutes", 10)
			if lockMinutes < 1 {
				lockMinutes = 1
			}
			_, err = s.app.db.Query("users").
				Where("id", "=", user.ID).
				Where("login_fail", ">=", maxFail).
				Update(s.ctx, map[string]any{
					"locked_until": now.Add(time.Duration(lockMinutes) * time.Minute),
					"login_fail":   0,
				})
			if err != nil {
				return LoginResult{}, err
			}
			s.auditGuest("auth", "user.locked", "success", map[string]any{"user_id": user.ID})
		}
		s.auditGuest("auth", failureAction, "fail", map[string]any{"user_id": user.ID, "fail_count": fail})
		return loginFailure("invalid_credentials"), nil
	}
	update := map[string]any{"login_fail": 0, "locked_until": nil}
	rehashed := ""
	if passwordNeedsRehash(user.Password) {
		if fresh, err := hashPassword(password); err == nil {
			update["password"] = fresh
			rehashed = fresh
		} else {
			s.app.logError("transparent password rehash failed", err)
		}
	}
	if _, err := s.app.db.Query("users").Where("id", "=", user.ID).Update(s.ctx, update); err != nil {
		return LoginResult{}, err
	}
	if rehashed != "" {
		user.Password = rehashed
	}
	if confirmation {
		s.auditGuest("auth", "password.confirm", "success", map[string]any{"user_id": user.ID})
		return LoginResult{OK: true}, nil
	}
	if err := s.loginUser(user); err != nil {
		return LoginResult{}, err
	}
	s.audit("auth", "login", "success", map[string]any{"user_id": user.ID})
	return LoginResult{OK: true, Code: "login_success", Msg: authMessage("login_success")}, nil
}

// confirmCurrentPassword 与登录共享持久化失败计数、账号锁和锁定期。
func (s *reqState) confirmCurrentPassword(password string) bool {
	current := s.currentUser()
	if current == nil || password == "" || !s.app.rateAllowIP(s.ctx, "password_confirm", clientIP(s.r, s.opts), 20) {
		return false
	}
	if !s.app.rateAllowFor(s.ctx, "password_check", "user:"+fmtUint(current.ID), 20, 60) {
		return false
	}
	ok := false
	err := s.app.db.WithLock(s.ctx, "login_"+fmtUint(current.ID), loginLockWaitSeconds, func() error {
		row, err := s.app.db.Query("users").Where("id", "=", current.ID).First(s.ctx)
		if err != nil {
			return err
		}
		fresh := userFromRow(row)
		if fresh == nil || !subtleCompare(passwordFingerprint(current.Password), passwordFingerprint(fresh.Password)) {
			s.audit("auth", "password.confirm", "fail", map[string]any{"reason": "identity_changed"})
			return nil
		}
		result, err := s.attemptUser(fresh, fresh.Username, password, true)
		if err != nil {
			return err
		}
		ok = result.OK
		return nil
	})
	if err != nil {
		s.app.logError("password confirmation failed", err)
		return false
	}
	return ok
}

// changePassword 在账号锁内读取最新凭据，验证原密码和历史，最后以旧哈希条件原子提交。
func (s *reqState) changePassword(userID uint64, oldPassword *string, newPassword string) LoginResult {
	if oldPassword != nil {
		current := s.currentUser()
		if current == nil || current.ID != userID || !s.confirmCurrentPassword(*oldPassword) {
			s.audit("auth", "password.change", "fail", map[string]any{"user_id": userID, "reason": "old_wrong"})
			return loginFailure("old_password_wrong")
		}
	}
	var result LoginResult
	err := s.app.db.WithLock(s.ctx, "login_"+fmtUint(userID), loginLockWaitSeconds, func() error {
		var err error
		result, err = s.changePasswordLocked(userID, oldPassword, newPassword)
		return err
	})
	if err != nil {
		s.app.logError("change password failed", err)
		return loginFailure("throttled")
	}
	return result
}

var errPasswordConflict = errors.New("password identity changed")

func (s *reqState) changePasswordLocked(userID uint64, oldPassword *string, newPassword string) (LoginResult, error) {
	row, err := s.app.db.Query("users").Where("id", "=", userID).First(s.ctx)
	if err != nil {
		return LoginResult{}, err
	}
	user := userFromRow(row)
	if user == nil {
		return loginFailure("user_not_found"), nil
	}
	if oldPassword != nil && !verifyPassword(*oldPassword, user.Password) {
		s.audit("auth", "password.change", "fail", map[string]any{"user_id": userID, "reason": "old_wrong"})
		return loginFailure("old_password_wrong"), nil
	}
	code := s.app.validatePasswordCode(newPassword, user.Username)
	if code != "" {
		s.audit("auth", "password.change", "fail", map[string]any{"user_id": userID, "reason": code})
		return loginFailure(code), nil
	}
	historyCount := s.optInt("pwd_history_count", 0)
	if historyCount > 0 {
		history, err := s.app.db.Query("password_history").Where("user_id", "=", userID).OrderBy("id", "DESC").Limit(historyCount, 0).Select(s.ctx, "password_hash")
		if err != nil {
			return LoginResult{}, err
		}
		hashes := []string{user.Password}
		for _, h := range history {
			hashes = append(hashes, h.Str("password_hash"))
		}
		for _, h := range hashes {
			if verifyPassword(newPassword, h) {
				s.audit("auth", "password.change", "fail", map[string]any{"user_id": userID, "reason": "pwd_history_hit"})
				return loginFailure("pwd_history_hit", historyCount), nil
			}
		}
	}
	newHash, err := hashPassword(newPassword)
	if err != nil {
		return LoginResult{}, err
	}
	now := s.app.now()
	err = s.app.db.WithTx(s.ctx, func(tx *store.Tx) error {
		changed, err := tx.Query("users").
			Where("id", "=", user.ID).
			Where("password", "=", user.Password).
			Update(s.ctx, map[string]any{"password": newHash, "password_changed_at": now, "login_fail": 0, "locked_until": nil})
		if err != nil {
			return err
		}
		if changed != 1 {
			return errPasswordConflict
		}
		if historyCount > 0 {
			if _, err := tx.Query("password_history").Insert(s.ctx, map[string]any{"user_id": user.ID, "password_hash": user.Password, "created_at": now}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errPasswordConflict) {
			s.audit("auth", "password.change", "fail", map[string]any{"user_id": userID, "reason": "write_conflict"})
			return loginFailure("throttled"), nil
		}
		return LoginResult{}, err
	}
	if s.sess != nil && s.sess.UID == userID {
		// 本人改密刷新会话 ID，其他会话因口令指纹失配自动失效。
		oldID := s.sess.ID
		if err := s.app.sessions.Delete(s.ctx, oldID); err != nil {
			s.app.logError("delete old session after password change failed", err)
		}
		fresh, ferr := newBlankSession()
		if ferr != nil {
			return LoginResult{}, ferr
		}
		fresh.UID = userID
		fresh.Role = user.Role
		fresh.LastActive = time.Now().Unix()
		fresh.PwdFP = passwordFingerprint(newHash)
		fresh.CSRF = ""
		s.sess = fresh
		s.user = nil
		s.loaded = false
		httpSetSessionCookie(s.w, s.r, s.opts, fresh.ID)
	}
	s.audit("auth", "password.change", "success", map[string]any{"user_id": userID})
	return LoginResult{OK: true, Code: "pwd_changed", Msg: authMessage("pwd_changed")}, nil
}

// validateUsername 用于注册入口；密码规则不绑定大小写。
var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9_]{3,32}$`)
