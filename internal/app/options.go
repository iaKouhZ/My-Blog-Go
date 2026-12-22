package app

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const optionCipherPrefix = "enc:v1:"

// 已知需要静态加密的插件密钥；其余 plugin_* 敏感命名按后缀兜底。
var sensitiveOptionKeys = map[string]bool{
	"plugin_smtp-mailer_password":         true,
	"plugin_aliyun-sms_access_key_secret": true,
	"plugin_qq-login_appkey":              true,
	"plugin_qq-login_secret":              true,
}

var sensitiveOptionSuffixes = []string{"_password", "_secret", "_appkey", "_token"}

// isSensitiveOptionKey 判断选项是否按密钥处理：命中已知键，或 plugin_* 且以敏感语义结尾。
func isSensitiveOptionKey(key string) bool {
	if sensitiveOptionKeys[key] {
		return true
	}
	if !strings.HasPrefix(key, "plugin_") {
		return false
	}
	lower := strings.ToLower(key)
	for _, suffix := range sensitiveOptionSuffixes {
		if strings.HasSuffix(lower, suffix) && len(lower) > len("plugin_")+len(suffix) {
			return true
		}
	}
	return false
}

// secretMaterial 返回派生密钥用的根材料：优先显式 MYBLOG_SECRET_KEY，否则退回 DSN；
// 派生仅用于进程内，根材料不写入数据库，密钥角色经用途标签域分离。
func (a *App) secretMaterial() []byte {
	if a != nil && a.cfg.SecretKey != "" {
		return []byte(a.cfg.SecretKey)
	}
	if a != nil {
		return []byte(a.cfg.DSN)
	}
	return nil
}

func derivePurposeKey(purpose string, material []byte) []byte {
	h := sha256.New()
	h.Write([]byte("myblog:"))
	h.Write([]byte(purpose))
	h.Write([]byte(":v1:"))
	h.Write(material)
	return h.Sum(nil)
}

func (a *App) optionEncryptionKey() []byte {
	return derivePurposeKey("options-encryption", a.secretMaterial())
}

func (a *App) verifyCodeKey() []byte {
	return derivePurposeKey("verify-code-hmac", a.secretMaterial())
}

func optionAAD(key string) []byte {
	return []byte("myblog:option:" + key)
}

// encryptOptionValue 对敏感选项明文做 AES-256-GCM 加密，输出带 enc:v1: 前缀的密文。
// 非敏感键与空值原样写入；AAD 绑定键名，避免密文在不同键之间被替换。
func (a *App) encryptOptionValue(key, plaintext string) (string, error) {
	if !isSensitiveOptionKey(key) || plaintext == "" {
		return plaintext, nil
	}
	block, err := aes.NewCipher(a.optionEncryptionKey())
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nonce, []byte(plaintext), optionAAD(key))
	payload := make([]byte, 0, len(nonce)+len(sealed))
	payload = append(payload, nonce...)
	payload = append(payload, sealed...)
	return optionCipherPrefix + base64.StdEncoding.EncodeToString(payload), nil
}

// decryptOptionValue 解密敏感选项；无前缀的历史明文按迁移过渡原样返回。
// 解密失败返回错误且绝不把密文当作明文暴露，由调用方 fail-close 为未配置并告警。
func (a *App) decryptOptionValue(key, stored string) (string, error) {
	if !isSensitiveOptionKey(key) {
		return stored, nil
	}
	if !strings.HasPrefix(stored, optionCipherPrefix) {
		return stored, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, optionCipherPrefix))
	if err != nil {
		return "", errors.New("option ciphertext malformed")
	}
	block, err := aes.NewCipher(a.optionEncryptionKey())
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize+gcm.Overhead() {
		return "", errors.New("option ciphertext truncated")
	}
	plain, err := gcm.Open(nil, raw[:nonceSize], raw[nonceSize:], optionAAD(key))
	if err != nil {
		return "", errors.New("option ciphertext authentication failed")
	}
	return string(plain), nil
}

// optionDefaults 是首次启动的冻结基线；已有键不覆盖，安全默认值不可调低。
var optionDefaults = []struct{ Key, Value string }{
	{"site_name", "个人博客"},
	{"site_motto", ""},
	{"site_description", ""},
	{"site_created_year", strconv.Itoa(time.Now().In(siteLocation("Asia/Shanghai")).Year())},
	{"posts_per_page", "10"},
	{"post_audit", "0"},
	{"comment_audit", "0"},
	{"comments_closed", "0"},
	{"active_theme", "default"},
	{"active_plugins", "[]"},
	{"rewrite_enabled", "1"},
	{"timezone", "Asia/Shanghai"},
	{"admin_locale", "zh_CN"},
	{"register_disabled", "0"},
	{"log_retention_days", "180"},
	{"login_max_fail", "5"},
	{"login_lock_minutes", "10"},
	{"session_timeout_minutes", "30"},
	{"pwd_expire_enabled", "0"},
	{"pwd_expire_days", "90"},
	{"pwd_history_count", "0"},
	{"ip_header_enabled", "0"},
	{"ip_header_name", "X-Forwarded-For"},
	{"trusted_proxy_cidrs", defaultTrustedProxyCIDRs},
	{"img_ext_hosts", "[]"},
	{"debug", "0"},
	{"require_signed_packages", "1"},
	{"schema_version", "2"},
}

// loadOptions 读取数据库中的全部站点选项；过期限流旧记录不进入业务快照。
// 敏感键在读取时透明解密，解密失败按未配置处理（fail-close）并记录告警，不暴露密文。
func (a *App) loadOptions(ctx context.Context) (map[string]string, error) {
	rows, err := a.db.Query("options").Where("option_key", "NOT LIKE", `throttle\_%`).Select(ctx, "option_key", "option_value")
	if err != nil {
		return nil, err
	}
	opts := make(map[string]string, len(rows))
	for _, row := range rows {
		key := row.Str("option_key")
		value := row.Str("option_value")
		if isSensitiveOptionKey(key) {
			plain, decryptErr := a.decryptOptionValue(key, value)
			if decryptErr != nil {
				a.logError("option decryption failed key="+key, decryptErr)
				continue
			}
			value = plain
		}
		opts[key] = value
	}
	return opts, nil
}

// GetOption 读取最新选项，供 CLI/后台服务使用。
// 敏感键透明解密；解密失败时返回 fallback 与错误，不泄露密文。
func (a *App) GetOption(ctx context.Context, key, fallback string) (string, error) {
	row, err := a.db.Query("options").Where("option_key", "=", key).First(ctx, "option_key", "option_value")
	if err != nil {
		return fallback, err
	}
	if row == nil {
		return fallback, nil
	}
	value := row.Str("option_value")
	if isSensitiveOptionKey(key) {
		plain, decryptErr := a.decryptOptionValue(key, value)
		if decryptErr != nil {
			a.logError("option decryption failed key="+key, decryptErr)
			return fallback, decryptErr
		}
		return plain, nil
	}
	return value, nil
}

// SetOption 原子写入选项；数组经调用方序列化，敏感键落库前透明加密，返回统一由数据库驱动处理。
func (a *App) SetOption(ctx context.Context, key, value string) error {
	stored := value
	if isSensitiveOptionKey(key) {
		encrypted, encryptErr := a.encryptOptionValue(key, value)
		if encryptErr != nil {
			a.logError("option encryption failed key="+key, encryptErr)
			return encryptErr
		}
		stored = encrypted
	}
	_, err := a.db.Query("options").Upsert(ctx, map[string]any{"option_key": key, "option_value": stored}, []string{"option_value"})
	if err != nil {
		return err
	}
	if key == "timezone" {
		// 站点时区变更后立即同步存储层换算口径，避免运行中读写偏移。
		a.applySiteLocation(value)
	}
	return nil
}

// seedDefaults 只在键不存在时插入默认值，绝不覆盖存量 PHP 站设置。
func (a *App) seedDefaults(ctx context.Context) error {
	for _, d := range optionDefaults {
		row, err := a.db.Query("options").Where("option_key", "=", d.Key).First(ctx, "option_key")
		if err != nil {
			return err
		}
		if row == nil {
			if _, err := a.db.Query("options").Insert(ctx, map[string]any{"option_key": d.Key, "option_value": d.Value}); err != nil {
				return err
			}
		}
	}
	return nil
}

// setOptionSnapshot 写入数据库并同步当前请求快照；快照保存明文以维持同请求语义。
func (s *reqState) setOption(key, value string) error {
	if err := s.app.SetOption(s.ctx, key, value); err != nil {
		return err
	}
	s.opts[key] = value
	return nil
}

func (s *reqState) opt(key, fallback string) string {
	if v, ok := s.opts[key]; ok {
		return v
	}
	return fallback
}

func (s *reqState) optInt(key string, fallback int) int {
	v, err := strconv.Atoi(strings.TrimSpace(s.opt(key, "")))
	if err != nil {
		return fallback
	}
	return v
}

func (s *reqState) optJSONStrings(key string) []string {
	var out []string
	if raw := s.opt(key, ""); raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

func jsonString(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// siteLocation 解析站点时区；空值或非法输入回退到 Asia/Shanghai，最后兜底固定东八区。
func siteLocation(tz string) *time.Location {
	name := strings.TrimSpace(tz)
	if name == "" {
		name = "Asia/Shanghai"
	}
	if loc, err := time.LoadLocation(name); err == nil && loc != nil {
		return loc
	}
	if loc, err := time.LoadLocation("Asia/Shanghai"); err == nil {
		return loc
	}
	return time.FixedZone("CST", 8*3600)
}

// currentLocation 返回当前站点时区；未初始化时回退默认时区，避免读取 nil。
func (a *App) currentLocation() *time.Location {
	if a != nil && a.loc != nil {
		return a.loc
	}
	return siteLocation("Asia/Shanghai")
}

// applySiteLocation 同步更新 App 与存储层的站点时区，保证读写与显示同一口径。
func (a *App) applySiteLocation(tz string) *time.Location {
	loc := siteLocation(tz)
	if a.db != nil {
		a.db.SetLocation(loc)
	}
	a.loc = loc
	return loc
}

// now 格式化为数据库 DATETIME（站点本地时区）。
func (a *App) now() time.Time { return time.Now().In(a.currentLocation()) }

func (a *App) nowString() string { return a.now().Format("2006-01-02 15:04:05") }

// effectiveLogRetention 强制留存下限 180 天，任何后台输入都不能缩短。
func effectiveLogRetention(days int) int {
	if days < 180 {
		return 180
	}
	return days
}

// safeIntOption 将异常大的输入钳制到范围，防止溢出。
func clampInt(v, lo, hi int) int {
	if hi < lo {
		lo, hi = hi, lo
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

var errOptionInvalid = fmt.Errorf("invalid option value")

func parseIntStrict(raw string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, errOptionInvalid
	}
	return n, nil
}
