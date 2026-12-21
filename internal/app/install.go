package app

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	stdhtml "html"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// installTokenMatches 用固定长度摘要做常量时间比较，避免令牌比较泄露长度或前缀信息。
func installTokenMatches(configured, provided string) bool {
	if configured == "" || provided == "" {
		return false
	}
	expected := sha256.Sum256([]byte(configured))
	actual := sha256.Sum256([]byte(provided))
	return subtle.ConstantTimeCompare(expected[:], actual[:]) == 1
}

func (a *App) installed(ctx context.Context) (bool, error) {
	if _, err := os.Stat(a.cfg.InstallLock); err == nil {
		return true, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	n, err := a.db.Query("users").Where("role", "=", "admin").Count(ctx)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (a *App) handleInstall(s *reqState) {
	if a.cfg.InstallToken == "" {
		// 未配置一次性初始化令牌时不暴露 Web 初始化入口，只能通过本机 CLI -init-admin 初始化。
		http.NotFound(s.w, s.r)
		return
	}
	installed, err := a.installed(s.ctx)
	if err != nil {
		a.logError("install state check failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	if installed {
		http.NotFound(s.w, s.r)
		return
	}
	errorText := ""
	username, nickname, email := "", "", ""
	if s.r.Method == http.MethodPost {
		// 初始化页无需登录即可反复提交，若不限流，密码强度校验与写库都可被无限次尝试。
		if !a.rateAllowIP(s.ctx, "install", clientIP(s.r, s.opts), 10) {
			s.auditGuest("security", "install.throttled", "fail", nil)
			s.w.Header().Set("Retry-After", "60")
			http.Error(s.w, "请求过于频繁，请稍后再试", http.StatusTooManyRequests)
			return
		}
		token := s.postPassword("install_token", 128)
		if !installTokenMatches(a.cfg.InstallToken, token) {
			reason := "mismatch"
			if token == "" {
				reason = "missing"
			}
			// 只记录拒绝原因，绝不把提交的令牌或配置令牌写入审计/日志。
			s.auditGuest("security", "install.token_denied", "fail", map[string]any{"reason": reason})
			http.Error(s.w, "初始化令牌无效", http.StatusForbidden)
			return
		}
		username = s.inputText("username", "", 32, fromPost)
		nickname = s.inputText("nickname", "", 64, fromPost)
		email = s.inputEmail("email", "", fromPost)
		password := s.postPassword("password", 128)
		password2 := s.postPassword("password2", 128)
		if !usernamePattern.MatchString(username) {
			errorText = "管理员用户名须为 3-32 位字母、数字或下划线"
		} else if password != password2 {
			errorText = "两次输入的密码不一致"
		} else if code := a.validatePasswordCode(password, username); code != "" {
			errorText = authMessage(code)
		} else {
			_, err := a.InitAdmin(s.ctx, username, password, nickname, email)
			if err != nil {
				a.logError("initialization failed", err)
				errorText = "初始化失败，请查看服务器错误日志"
			} else {
				a.installDone.Store(true)
				s.flashSet("success", "初始化完成，请使用管理员账号登录")
				s.redirect(a.urlFor(s, "login", nil))
				return
			}
		}
	}
	csrf := stdhtml.EscapeString(s.csrfToken())
	body := `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>My-Blog 初始化</title><style>body{font-family:system-ui,sans-serif;background:#f5f7fb;color:#233;margin:0;padding:40px 16px}.card{max-width:460px;margin:auto;background:#fff;padding:28px;border-radius:12px;box-shadow:0 8px 30px rgba(0,0,0,.08)}label{display:block;margin:14px 0 6px}input{width:100%;box-sizing:border-box;padding:10px;border:1px solid #ccd;border-radius:6px}button{margin-top:20px;width:100%;padding:11px;border:0;border-radius:6px;background:#2563eb;color:#fff;font-size:15px}.err{background:#fee;color:#900;padding:10px;border-radius:6px}.hint{color:#667;font-size:13px}</style></head><body><div class="card"><h1>My-Blog 首次初始化</h1><p class="hint">数据库已由环境变量注入。请填写部署时配置的初始化令牌并创建首位管理员；初始化完成后本页面自动关闭。</p>`
	if errorText != "" {
		body += `<div class="err">` + stdhtml.EscapeString(errorText) + `</div>`
	}
	body += `<form method="post" action="` + stdhtml.EscapeString(a.basePath()+"/install") + `"><input type="hidden" name="_csrf" value="` + csrf + `">` +
		`<label>初始化令牌</label><input type="password" name="install_token" maxlength="128" autocomplete="off" required>` +
		`<label>管理员用户名</label><input name="username" maxlength="32" value="` + stdhtml.EscapeString(username) + `" required>` +
		`<label>昵称（可选）</label><input name="nickname" maxlength="64" value="` + stdhtml.EscapeString(nickname) + `">` +
		`<label>邮箱（可选）</label><input type="email" name="email" maxlength="128" value="` + stdhtml.EscapeString(email) + `">` +
		`<label>密码（8-64 位，至少三类字符）</label><input type="password" name="password" maxlength="64" autocomplete="new-password" required>` +
		`<label>确认密码</label><input type="password" name="password2" maxlength="64" autocomplete="new-password" required>` +
		`<button type="submit">创建管理员并完成初始化</button></form></div></body></html>`
	s.w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = s.w.Write([]byte(body))
}

// InitAdmin 供首次初始化页与 CLI -init-admin 共用；只允许在无管理员且无锁文件时执行一次。
func (a *App) InitAdmin(ctx context.Context, username, password, nickname, email string) (uint64, error) {
	if !usernamePattern.MatchString(username) {
		return 0, errors.New("用户名须为 3-32 位字母、数字或下划线")
	}
	if code := a.validatePasswordCode(password, username); code != "" {
		return 0, errors.New(authMessage(code))
	}
	if email != "" && !emailPattern.MatchString(email) {
		return 0, errors.New("邮箱格式不合法")
	}
	if nickname == "" {
		nickname = username
	}
	var newID uint64
	err := a.db.WithLock(ctx, "install_init", 5, func() error {
		installed, err := a.installed(ctx)
		if err != nil {
			return err
		}
		if installed {
			return errors.New("站点已初始化")
		}
		hash, err := hashPassword(password)
		if err != nil {
			return err
		}
		now := a.now()
		id, err := a.writeUser(ctx, nil, true, 0, map[string]any{
			"username": username, "nickname": nickname, "password": hash, "email": normalizeEmailValue(email),
			"phone": "", "avatar": "", "role": "admin", "status": 1, "is_banned": 0, "is_deleted": 0,
			"password_changed_at": now, "login_fail": 0, "locked_until": nil, "created_at": now,
		})
		if err != nil {
			return err
		}
		newID = id
		if err := os.MkdirAll(filepath.Dir(a.cfg.InstallLock), 0o750); err != nil {
			return fmt.Errorf("create installation lock directory: %w", err)
		}
		f, err := os.OpenFile(a.cfg.InstallLock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("create installation lock: %w", err)
		}
		_, werr := f.WriteString("installed\n")
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		if cerr != nil {
			return cerr
		}
		// 默认分类便于立即写文章。
		if n, err := a.db.Query("categories").Count(ctx); err == nil && n == 0 {
			_, _ = a.db.Query("categories").Insert(ctx, map[string]any{"name": "默认分类", "slug": "default", "description": "站点默认分类", "sort": 0})
		}
		return nil
	})
	if err != nil {
		if strings.Contains(err.Error(), "已初始化") {
			return 0, err
		}
		return 0, err
	}
	a.auditRaw(ctx, "0.0.0.0", "cli", newID, "admin", "user", "admin.init", "success", map[string]any{"username": username})
	a.installDone.Store(true)
	return newID, nil
}
