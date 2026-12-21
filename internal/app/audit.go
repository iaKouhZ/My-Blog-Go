package app

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	auditPhonePattern = regexp.MustCompile(`1[3-9][0-9]{9}`)
	auditEmailPattern = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
)

func (a *App) logError(message string, err error) {
	if err != nil {
		// 使用 %q 转义换行与控制字符，避免错误文本注入伪造日志行。
		log.Printf("[myblog] %s: %s", strconv.Quote(message), strconv.Quote(err.Error()))
	}
}

// maskEmail 保留首字符与本域，用于日志与页面展示的邮箱脱敏。
func maskEmail(email string) string {
	at := strings.IndexByte(email, '@')
	if at < 0 {
		return "***"
	}
	keep := ""
	if at > 0 {
		keep = email[:1]
	}
	return keep + "***@" + email[at+1:]
}

// maskPhone 按 PHP 口径输出 138****1234，非法号码统一隐藏。
func maskPhone(phone string) string {
	if !phonePattern.MatchString(phone) {
		return "***"
	}
	return phone[:3] + "****" + phone[7:]
}

func maskString(value string) string {
	value = auditPhonePattern.ReplaceAllStringFunc(value, maskPhone)
	return auditEmailPattern.ReplaceAllStringFunc(value, maskEmail)
}

var sensitiveKeyParts = []string{"password", "passwd", "secret", "token", "code"}

// sanitizeDetail 递归剔除敏感键，并对手机号/邮箱沿线打码；键名 content 的正文快照按取证要求保留。
func sanitizeDetail(detail map[string]any) map[string]any {
	out := make(map[string]any, len(detail))
	for key, value := range detail {
		lower := strings.ToLower(key)
		for _, frag := range sensitiveKeyParts {
			if strings.Contains(lower, frag) {
				out[key] = "***"
				goto next
			}
		}
		out[key] = sanitizeValue(lower, value)
	next:
	}
	return out
}

func sanitizeValue(lowerKey string, v any) any {
	switch x := v.(type) {
	case map[string]any:
		return sanitizeDetail(x)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = sanitizeValue("", item)
		}
		return out
	case []string:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = sanitizeValue("", item)
		}
		return out
	case string:
		if lowerKey == "content" {
			return x
		}
		return maskString(x)
	default:
		return x
	}
}

func truncateText(v string, maxRunes int) string {
	if utf8.RuneCountInString(v) <= maxRunes {
		return v
	}
	return string([]rune(v)[:maxRunes])
}

// auditRaw 写入一条完整审计记录；失败只进服务日志，不阻断业务也不静默丢弃。
func (a *App) auditRaw(ctx context.Context, ip, ua string, userID uint64, role, category, action, result string, detail map[string]any) {
	if result != "success" {
		result = "fail"
	}
	if role == "" {
		role = "guest"
	}
	clean := sanitizeDetail(detail)
	encoded, err := json.Marshal(clean)
	if err != nil {
		a.logError("audit detail encode failed", fmt.Errorf("%s/%s: %w", category, action, err))
		encoded = []byte("{}")
	}
	_, err = a.db.Query("logs").Insert(ctx, map[string]any{
		"user_id":    userID,
		"role":       role,
		"category":   truncateText(category, 24),
		"action":     truncateText(action, 64),
		"result":     result,
		"detail":     string(encoded),
		"ip":         ip,
		"ua":         ua,
		"created_at": a.nowString(),
	})
	if err != nil {
		a.logError("audit insert failed", fmt.Errorf("%s/%s: %w", category, action, err))
	}
}

// audit 以当前已认证身份作快照；未登录用户固定为 guest。
func (s *reqState) audit(category, action, result string, detail map[string]any) {
	var uid uint64
	role := "guest"
	if u := s.currentUser(); u != nil {
		uid = u.ID
		role = u.Role
	}
	s.app.auditRaw(s.ctx, clientIP(s.r, s.opts), clientUA(s.r), uid, role, category, action, result, detail)
}

func (s *reqState) auditGuest(category, action, result string, detail map[string]any) {
	s.app.auditRaw(s.ctx, clientIP(s.r, s.opts), clientUA(s.r), 0, "guest", category, action, result, detail)
}

// AuditSystem 为 CLI 维护命令写入不含客户端材料的安全审计。
func (a *App) AuditSystem(ctx context.Context, role, action, result string, detail map[string]any) {
	a.auditRaw(ctx, "0.0.0.0", "cli", 0, role, "security", action, result, detail)
}
