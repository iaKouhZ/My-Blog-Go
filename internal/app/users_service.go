package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/go-sql-driver/mysql"
)

// userConflictError 只携带冲突字段名或 duplicate，不向日志/页面泄露原始联系方式。
type userConflictError struct{ Field string }

func (e *userConflictError) Error() string { return e.Field }

// writeUser 串行裁决用户名/邮箱/手机号唯一性，兼容尚未补齐唯一索引的存量库。
func (a *App) writeUser(ctx context.Context, actor *User, isAdmin bool, userID uint64, data map[string]any) (uint64, error) {
	if role, ok := data["role"].(string); ok && role != "user" && !isAdmin {
		return 0, errors.New("user role change requires manage_users")
	}
	var id uint64
	err := a.db.WithLock(ctx, "user_contacts", 5, func() error {
		for _, field := range []string{"username", "email", "phone"} {
			raw, exists := data[field]
			if !exists || raw == nil {
				continue
			}
			val := fmt.Sprint(raw)
			if val == "" {
				continue
			}
			q := a.db.Query("users").Where(field, "=", val)
			if userID > 0 {
				q.Where("id", "!=", userID)
			}
			existing, err := q.Value(ctx, "id")
			if err != nil {
				return err
			}
			if existing != nil {
				return &userConflictError{Field: field}
			}
		}
		if userID > 0 {
			delete(data, "id")
			if _, err := a.db.Query("users").Where("id", "=", userID).Update(ctx, data); err != nil {
				return err
			}
			id = userID
			return nil
		}
		newID, err := a.db.Query("users").Insert(ctx, data)
		if err != nil {
			return err
		}
		id = int64ToUint64(newID)
		return nil
	})
	if err != nil {
		var conflict *userConflictError
		if errors.As(err, &conflict) {
			return 0, err
		}
		var me *mysql.MySQLError
		if errors.As(err, &me) && me.Number == 1062 {
			return 0, &userConflictError{Field: "duplicate"}
		}
		return 0, err
	}
	return id, nil
}

// normalizeEmailValue 把空邮箱存为 NULL，保持 uk_email 与 PHP 版兼容。
func normalizeEmailValue(email string) any {
	if email == "" {
		return nil
	}
	return email
}

func conflictField(err error) string {
	var conflict *userConflictError
	if errors.As(err, &conflict) {
		return conflict.Field
	}
	var me *mysql.MySQLError
	if errors.As(err, &me) && me.Number == 1062 {
		return "duplicate"
	}
	return "internal"
}

// resetDestination 让找回密码发送与提交共用渠道选择，避免按账号类型分叉失配。
func (s *reqState) resetDestination(user *User, account string) (channel, target string) {
	if !strings.Contains(account, "@") && user.Phone != "" && s.verifyProvider("sms") != "" {
		return "sms", user.Phone
	}
	return "email", user.Email
}
