package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var throttleBucketPattern = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

type throttleKey string

// keyDigestHex 对限流/验证码存储键做归一化摘要，不用于口令或签名等安全认证。
func keyDigestHex(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// lockDigestHex 生成用于 store.WithLock 的短摘要：锁名上限 64 字符，
// 取 SHA-256 十六进制前 48 位（192 位），为前缀留足长度同时保持足够碰撞裕度。
func lockDigestHex(v string) string {
	return keyDigestHex(v)[:48]
}

// md5Hex 保留旧函数名兼容尚未迁移的调用方；改用满足锁名长度上限的 SHA-256 短摘要。
func md5Hex(v string) string {
	return lockDigestHex(v)
}

func throttleLockName(key throttleKey) string {
	return "throttle_" + lockDigestHex(string(key))
}

// rateAllowIP 按客户端 IP 与业务桶裁决一分钟窗口；取锁失败一律拒绝。
func (a *App) rateAllowIP(ctx context.Context, bucket string, ip string, maxPerMinute int) bool {
	if !throttleBucketPattern.MatchString(bucket) {
		return false
	}
	key := throttleKey(bucket + "_" + keyDigestHex(clientIPKey(ip)))
	return a.takeThrottle(ctx, key, maxPerMinute, 60, true)
}

// rateAllowFor 按可信账号等主体限流，窗口与 IP 隔离，防止轮换地址绕过额度。
func (a *App) rateAllowFor(ctx context.Context, bucket, identity string, max, windowSeconds int) bool {
	if !throttleBucketPattern.MatchString(bucket) || identity == "" || windowSeconds < 1 || windowSeconds > 86400 {
		return false
	}
	raw := "subject_" + keyDigestHex(bucket+"|"+strconv.Itoa(windowSeconds)+"|"+identity)
	return a.takeThrottle(ctx, throttleKey(raw), max, windowSeconds, false)
}

func (a *App) takeThrottle(ctx context.Context, key throttleKey, max, windowSeconds int, legacy bool) bool {
	lock := throttleLockName(key)
	err := a.db.WithLock(ctx, lock, 3, func() error {
		now := time.Now().Unix()
		row, err := a.db.Query("plugin_data").
			Where("plugin", "=", coreThrottleOwner).
			Where("scope", "=", "global").
			Where("user_id", "=", 0).
			Where("data_key", "=", string(key)).
			First(ctx, "data_value")
		if err != nil {
			return err
		}
		stored := ""
		if row == nil && legacy {
			val, err := a.db.Query("options").Where("option_key", "=", "throttle_"+string(key)).Value(ctx, "option_value")
			if err != nil {
				return err
			}
			if val != nil {
				stored = toStringValue(val)
			}
		} else if row != nil {
			stored = row.Str("data_value")
		}
		parts := strings.SplitN(stored, "|", 2)
		start, count := int64(0), int64(0)
		if len(parts) > 0 {
			start, _ = strconv.ParseInt(parts[0], 10, 64)
		}
		if len(parts) > 1 {
			count, _ = strconv.ParseInt(parts[1], 10, 64)
			if count < 0 {
				count = 0
			}
		}
		if start <= 0 || start > now || now-start >= int64(windowSeconds) {
			start, count = now, 0
		}
		if row != nil && count > int64(max) {
			return errThrottled
		}
		count++
		expireWindow := windowSeconds
		if expireWindow < 3600 {
			expireWindow = 3600
		}
		nowTime := a.now()
		_, err = a.db.Query("plugin_data").Upsert(ctx, map[string]any{
			"plugin":     coreThrottleOwner,
			"scope":      "global",
			"user_id":    0,
			"data_key":   string(key),
			"data_value": strconv.FormatInt(start, 10) + "|" + strconv.FormatInt(count, 10),
			"expires_at": time.Unix(start+int64(expireWindow)+60, 0).In(a.currentLocation()),
			"created_at": nowTime,
			"updated_at": nowTime,
		}, []string{"data_value", "expires_at", "updated_at"})
		if err != nil {
			return err
		}
		if count > int64(max) {
			return errThrottled
		}
		return nil
	})
	if errors.Is(err, errThrottled) {
		return false
	}
	if err != nil {
		a.logError("rate limit storage failed", err)
		return false
	}
	return true
}

var errThrottled = errors.New("rate limited")
