package app

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"myblog/internal/aliyun"
	"myblog/internal/hook"
	"myblog/internal/mail"
	"myblog/internal/store"
)

// builtinModule 描述编译进二进制的 L1 模块；默认全部禁用，由管理员显式启用。
type builtinModule struct {
	Slug            string
	Name            string
	Description     string
	Version         string
	ProviderChannel string // 非空表示该模块在加载时向内核验证码服务注册渠道能力。
	SendCode        func(*App, *reqState, string, string, string) bool
}

func (m builtinModule) DefaultOptions() map[string]string { return map[string]string{} }

func (a *App) initExtensions(ctx context.Context) error {
	a.bus = hook.NewBus(hook.WithDefaultTimeout(500*time.Millisecond), hook.WithErrorHandler(func(rec hook.ErrorRecord) {
		a.logError("hook callback failed event="+rec.Event+" owner="+rec.Owner+" policy="+rec.Policy.String(), rec.Err)
	}))
	a.extRuntimes = map[string]func(){}
	if a.qqHTTP == nil {
		a.qqHTTP = &http.Client{Timeout: 15 * time.Second}
	}
	list := []builtinModule{
		{Slug: "smtp-mailer", Name: "SMTP Mailer", Description: "通过 SMTP 发送邮箱验证码与测试邮件（纯 Go 标准库实现）", Version: "1.0.0", ProviderChannel: "email", SendCode: (*App).sendSMTPCode},
		{Slug: "aliyun-sms", Name: "Aliyun SMS", Description: "阿里云号码认证服务短信验证码（标准库 HMAC-SHA1 RPC 签名）", Version: "1.0.0", ProviderChannel: "sms", SendCode: (*App).sendAliyunCode},
		{Slug: "qq-login", Name: "QQ登录", Description: "使用 QQ 账号登录站点，支持绑定、换绑与解绑", Version: "1.0.0"},
	}
	a.builtinModules = map[string]builtinModule{}
	for _, m := range list {
		a.builtinModules[m.Slug] = m
	}
	for _, slug := range a.activePlugins(ctx) {
		a.registerModuleHooks(slug)
	}
	return a.loadDynamicExtensions(ctx)
}

// pluginEnvSecret 返回由环境变量注入的插件密钥：优先于数据库保存值，设置后后台页面跳过写库。
func (a *App) pluginEnvSecret(slug, key string) (string, bool) {
	if a == nil {
		return "", false
	}
	switch slug + "/" + key {
	case "smtp-mailer/password":
		if a.cfg.SMTPPassword != "" {
			return a.cfg.SMTPPassword, true
		}
	case "aliyun-sms/access_key_secret":
		if a.cfg.AliyunAccessKeySecret != "" {
			return a.cfg.AliyunAccessKeySecret, true
		}
	case "qq-login/appkey":
		if a.cfg.QQAppKey != "" {
			return a.cfg.QQAppKey, true
		}
	case "qq-login/secret":
		if a.cfg.QQSecret != "" {
			return a.cfg.QQSecret, true
		}
	}
	return "", false
}

func (s *reqState) pluginOption(slug, key, fallback string) string {
	if s.app != nil {
		if value, ok := s.app.pluginEnvSecret(slug, key); ok {
			return value
		}
	}
	if v, ok := s.opts["plugin_"+slug+"_"+key]; ok {
		return v
	}
	return fallback
}

func (s *reqState) isPluginActive(slug string) bool {
	for _, active := range s.optJSONStrings("active_plugins") {
		if active == slug {
			return s.app.pluginExists(slug)
		}
	}
	return false
}

// verifyProvider 只经模块声明的渠道能力返回 slug，验证码服务不硬编码插件名。
func (s *reqState) verifyProvider(channel string) string {
	for _, slug := range s.optJSONStrings("active_plugins") {
		m, ok := s.app.builtinModules[slug]
		if ok && m.ProviderChannel == channel && s.app.pluginExists(slug) {
			return slug
		}
	}
	return ""
}

var verifySceneAllowed = []string{"register", "reset", "profile"}
var verifyChannelAllowed = []string{"email", "sms"}

func (s *reqState) verifyTargetLock(channel, target string) string {
	return "vsend_" + lockDigestHex(channel+"|"+strings.ToLower(target))
}

// verifySend 在目标锁内完成重发间隔、每日上限、渠道发送与本地登记。
func (a *App) verifySend(s *reqState, scene, target, channel string) string {
	result, reason := "unavailable", "provider_failed"
	valid := containsString(verifySceneAllowed, scene) && containsString(verifyChannelAllowed, channel) && target != ""
	provider := s.verifyProvider(channel)
	if !valid {
		reason = "invalid_parameters"
	} else if provider == "" {
		result, reason = "channel_off", "channel_unavailable"
	} else {
		err := a.db.WithLock(s.ctx, s.verifyTargetLock(channel, target), 5, func() error {
			var sendErr error
			result, reason, sendErr = a.verifySendLocked(s, provider, scene, target, channel)
			return sendErr
		})
		if errors.Is(err, store.ErrLockTimeout) {
			result, reason = "throttled", "lock_timeout"
		} else if err != nil {
			a.logError("verification send failed", err)
			if result == "unavailable" && reason == "provider_failed" {
				reason = "provider_exception"
			}
		}
	}
	outcome := "fail"
	if result == "sent" {
		outcome = "success"
	}
	s.audit("verify", "verify.send", outcome, map[string]any{"scene": scene, "channel": channel, "target": target, "reason": reason})
	return result
}

func (a *App) verifySendLocked(s *reqState, provider, scene, target, channel string) (string, string, error) {
	now := a.now()
	recent, err := a.db.Query("verify_codes").Where("scene", "=", scene).Where("target", "=", target).Where("created_at", ">", now.Add(-60*time.Second)).Count(s.ctx)
	if err != nil {
		return "unavailable", "storage_error", err
	}
	if recent > 0 {
		return "retry", "resend_interval", nil
	}
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, a.loc)
	daily, err := a.db.Query("verify_codes").Where("target", "=", target).Where("created_at", ">=", midnight).Count(s.ctx)
	if err != nil {
		return "unavailable", "storage_error", err
	}
	if daily >= 10 {
		return "daily_limit", "daily_limit", nil
	}
	code, err := randomNumericCode()
	if err != nil {
		return "unavailable", "random_failed", err
	}
	sent := false
	if m, ok := a.builtinModules[provider]; ok && m.SendCode != nil {
		sent = m.SendCode(a, s, scene, target, code)
	} else {
		sent = a.dispatchVerifyFilter(s, provider, scene, target, channel, code)
	}
	if !sent {
		return "unavailable", "provider_failed", nil
	}
	return "sent", "", nil
}

// dispatchVerifyFilter 保留扩展过滤入口；L2/L3 不能声明验证码渠道，因此仅 L1 注册表能进入这里。
func (a *App) dispatchVerifyFilter(s *reqState, provider, scene, target, channel, code string) bool {
	_ = s
	_ = provider
	_ = scene
	_ = target
	_ = channel
	_ = code
	return false
}

func randomNumericCode() (string, error) {
	// 使用 crypto/rand.Int 均匀取样，避免模偏差与可预测序列。
	n, err := rand.Int(rand.Reader, big.NewInt(900000))
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(100000+n.Int64(), 10), nil
}

// verifyCodeTag 计算写入 verify_codes.code 的 8 位十六进制 HMAC 标签；
// 列宽仅 8，随机 6 位码在该前缀下的碰撞概率为 2^-32，无密钥无法离线穷举原文。
func (a *App) verifyCodeTag(code string) string {
	mac := hmac.New(sha256.New, a.verifyCodeKey())
	mac.Write([]byte(code))
	return hex.EncodeToString(mac.Sum(nil))[:8]
}

func isVerifyCodeTag(value string) bool {
	if len(value) != 8 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isLegacyNumericCode(value string) bool {
	if len(value) != 6 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

// constantTimeStringEqual 对齐长度后常量时间比较，避免按长度提前返回泄露时序。
func constantTimeStringEqual(x, y string) bool {
	xh := sha256.Sum256([]byte(x))
	yh := sha256.Sum256([]byte(y))
	return subtle.ConstantTimeCompare(xh[:], yh[:]) == 1
}

// verifyCodeMatches 新行按 8 位标签常量时间比对；历史 6 位明文旅为迁移过渡兼容校验，新写入不再产生明文。
func (a *App) verifyCodeMatches(stored, input string) bool {
	if isVerifyCodeTag(stored) {
		return constantTimeStringEqual(stored, a.verifyCodeTag(input))
	}
	if isLegacyNumericCode(stored) {
		return constantTimeStringEqual(stored, input)
	}
	return false
}

func (s *reqState) recordVerifySent(scene, target, code, channel string, ttl int) error {
	if ttl < 1 {
		ttl = 1
	}
	if ttl > 3600 {
		ttl = 3600
	}
	// 仅保存验证码的 HMAC 标签，明文只在发送给用户的邮件/短信中出现。
	tag := s.app.verifyCodeTag(code)
	_, err := s.app.db.Query("verify_codes").Insert(s.ctx, map[string]any{
		"scene": scene, "target": target, "code": tag, "channel": channel,
		"expires_at": s.app.now().Add(time.Duration(ttl) * time.Second),
		"used":       0, "attempts": 0, "created_at": s.app.now(),
	})
	return err
}

// verifyConsume 是唯一核验入口：最新码、目标锁内计数、错满作废、条件更新原子消费。
func (a *App) verifyConsume(s *reqState, scene, target, code, channel string) bool {
	provider := s.verifyProvider(channel)
	maxAttempts := 2
	if provider != "" {
		maxAttempts = clampInt(parseOptionInt(s.pluginOption(provider, "max_attempts", "2"), 2), 1, 5)
	}
	ok := false
	err := a.db.WithLock(s.ctx, s.verifyTargetLock(channel, target), 5, func() error {
		row, err := a.db.Query("verify_codes").Where("scene", "=", scene).Where("target", "=", target).Where("channel", "=", channel).OrderBy("id", "DESC").First(s.ctx)
		if err != nil {
			return err
		}
		if row == nil {
			return nil
		}
		now := a.now()
		expires := row.Time("expires_at")
		if row.Int("used") != 0 || !expires.After(now) || row.Int("attempts") >= maxAttempts {
			return nil
		}
		id := row.Int64("id")
		if !a.verifyCodeMatches(row.Str("code"), code) {
			attempts, err := a.db.Query("verify_codes").Where("id", "=", id).Where("used", "=", 0).Increment(s.ctx, "attempts", 1)
			if err != nil {
				return err
			}
			if attempts >= int64(maxAttempts) {
				if _, err := a.db.Query("verify_codes").Where("id", "=", id).Where("used", "=", 0).Update(s.ctx, map[string]any{"used": 1}); err != nil {
					return err
				}
			}
			return nil
		}
		affected, err := a.db.Query("verify_codes").Where("id", "=", id).Where("used", "=", 0).Where("attempts", "<", maxAttempts).Where("expires_at", ">", now).Update(s.ctx, map[string]any{"used": 1})
		if err != nil {
			return err
		}
		ok = affected > 0
		return nil
	})
	if err != nil {
		a.logError("verification consume failed", err)
		ok = false
	}
	outcome := "fail"
	if ok {
		outcome = "success"
	}
	s.audit("verify", "verify.check", outcome, map[string]any{"scene": scene, "channel": channel, "target": target})
	return ok
}

func parseOptionInt(raw string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return fallback
	}
	return n
}

// ---------- SMTP L1 module ----------

var smtpLangZh = map[string]string{ // #nosec G101 -- SMTP 设置页本地化文案，非硬编码凭据
	"page_title": "SMTP 发信设置", "mail_subject": "【%s】邮箱验证码",
	"mail_body": "您的验证码是：%s\n验证码 10 分钟内有效，请勿泄露给他人。", "saved": "配置已保存。",
	"test_invalid_email": "请填写有效的测试收件邮箱。", "test_need_config": "请先完成 SMTP 配置。",
	"test_subject": "【%s】测试邮件", "test_body": "这是一封测试邮件，SMTP 配置正常。",
	"test_sent": "测试邮件已发送，请查收。", "test_failed": "发送失败：%s",
	"label_host": "SMTP 主机", "label_port": "端口", "label_encryption": "加密方式", "enc_none": "无",
	"label_account": "发件邮箱", "label_passcode": "授权码", "label_from_name": "发件人名称",
	"label_max_attempts": "错误容忍次数（1-5）",
	"keep_placeholder":   "留空保持不变",
	"env_provided":       "已由环境变量提供",
	"save":               "保存配置", "test_placeholder": "测试收件邮箱", "test_send": "发送测试邮件",
}

var smtpLangEn = map[string]string{
	"page_title": "SMTP Mail Settings", "mail_subject": "[%s] Email Verification Code",
	"mail_body": "Your verification code is: %s\nValid for 10 minutes. Do not share it with anyone.", "saved": "Settings saved.",
	"test_invalid_email": "Please enter a valid test recipient email address.", "test_need_config": "Please complete the SMTP configuration first.",
	"test_subject": "[%s] Test Email", "test_body": "This is a test email. Your SMTP configuration is working.",
	"test_sent": "Test email sent, please check your inbox.", "test_failed": "Send failed: %s",
	"label_host": "SMTP Host", "label_port": "Port", "label_encryption": "Encryption", "enc_none": "None",
	"label_account": "Sender email", "label_passcode": "Authorization code", "label_from_name": "Sender name",
	"label_max_attempts": "Max attempts (1-5)",
	"keep_placeholder":   "Leave blank to keep unchanged",
	"env_provided":       "Provided by environment variable",
	"save":               "Save Settings", "test_placeholder": "Test recipient email", "test_send": "Send Test Email",
}

func pluginSmtpT(s *reqState, key string, args ...any) string {
	lang := smtpLangZh
	if s.opt("admin_locale", "zh_CN") == "en_US" {
		lang = smtpLangEn
	}
	text := lang[key]
	if text == "" {
		return key
	}
	as := make([]any, len(args))
	for i := range args {
		as[i] = fmt.Sprint(args[i])
	}
	return msgFormat(text, as...)
}

func (s *reqState) smtpClient() (*mail.Client, error) {
	cfg := mail.Config{
		Host:       strings.TrimSpace(s.pluginOption("smtp-mailer", "host", "")),
		Port:       parseOptionInt(s.pluginOption("smtp-mailer", "port", "465"), 465),
		Encryption: s.pluginOption("smtp-mailer", "encryption", "ssl"),
		Username:   strings.TrimSpace(s.pluginOption("smtp-mailer", "username", "")),
		Password:   s.pluginOption("smtp-mailer", "password", ""),
		FromName:   s.pluginOption("smtp-mailer", "from_name", s.opt("site_name", "个人博客")),
	}
	if !containsString([]string{"25", "465", "587"}, strconv.Itoa(cfg.Port)) || !containsString([]string{"none", "ssl", "tls"}, cfg.Encryption) || cfg.Host == "" || cfg.Username == "" {
		return nil, errors.New("not configured")
	}
	return mail.New(cfg)
}

func (a *App) sendSMTPCode(s *reqState, scene, target, code string) bool {
	client, err := s.smtpClient()
	if err != nil {
		s.audit("plugin", "smtp.send", "fail", map[string]any{"result": "fail", "reason": "not_configured"})
		return false
	}
	subject := pluginSmtpT(s, "mail_subject", s.opt("site_name", "个人博客"))
	body := pluginSmtpT(s, "mail_body", code)
	if err := client.Send(s.ctx, target, subject, body); err != nil {
		s.audit("plugin", "smtp.send", "fail", map[string]any{"result": "fail", "scene": scene, "error": truncateText(err.Error(), 120)})
		return false
	}
	if err := s.recordVerifySent(scene, target, code, "email", 600); err != nil {
		a.logError("record email verification failed", err)
		return false
	}
	s.audit("plugin", "smtp.send", "success", map[string]any{"result": "success", "scene": scene})
	return true
}

// ---------- Aliyun SMS L1 module ----------

func (a *App) sendAliyunCode(s *reqState, scene, target, code string) bool {
	keyID := strings.TrimSpace(s.pluginOption("aliyun-sms", "access_key_id", ""))
	keySecret := strings.TrimSpace(s.pluginOption("aliyun-sms", "access_key_secret", ""))
	signName := strings.TrimSpace(s.pluginOption("aliyun-sms", "sign_name", ""))
	templateCode := strings.TrimSpace(s.pluginOption("aliyun-sms", "template_code", "100001"))
	schemeName := strings.TrimSpace(s.pluginOption("aliyun-sms", "scheme_name", ""))
	validTime := clampInt(parseOptionInt(s.pluginOption("aliyun-sms", "valid_time", "10"), 10), 1, 60)
	interval := clampInt(parseOptionInt(s.pluginOption("aliyun-sms", "interval", "60"), 60), 0, 3600)
	if keyID == "" || keySecret == "" || templateCode == "" {
		s.audit("plugin", "aliyun-sms.send", "fail", map[string]any{"result": "fail", "reason": "not_configured"})
		return false
	}
	client := &aliyun.Client{AccessKeyID: keyID, AccessKeySecret: keySecret, Endpoint: "https://dypnsapi.aliyuncs.com"}
	templateParam, _ := json.Marshal(map[string]string{"code": code, "min": strconv.Itoa(validTime)})
	params := map[string]string{
		"PhoneNumber": target, "CountryCode": "86", "ValidTime": strconv.Itoa(validTime * 60),
		"Interval": strconv.Itoa(interval), "SignName": signName, "TemplateCode": templateCode,
		"TemplateParam": string(templateParam), "OutId": scene,
	}
	if schemeName != "" {
		params["SchemeName"] = schemeName
	}
	resp, err := client.Call(s.ctx, "SendSmsVerifyCode", params)
	if err != nil {
		reason := "network"
		var apiErr *aliyun.APIError
		if errors.As(err, &apiErr) {
			reason = "api_error"
		}
		a.logError("aliyun sms send failed", err)
		s.audit("plugin", "aliyun-sms.send", "fail", map[string]any{"result": "fail", "reason": reason, "scene": scene})
		return false
	}
	apiCode := ""
	if v, ok := resp["Code"].(string); ok {
		apiCode = v
	}
	if apiCode != "OK" {
		s.audit("plugin", "aliyun-sms.send", "fail", map[string]any{"result": "fail", "scene": scene, "api_code": apiCode})
		return false
	}
	if err := s.recordVerifySent(scene, target, code, "sms", validTime*60); err != nil {
		a.logError("record sms verification failed", err)
		return false
	}
	s.audit("plugin", "aliyun-sms.send", "success", map[string]any{"result": "success", "scene": scene})
	return true
}

func (a *App) pluginDataGet(ctx context.Context, slug, scope string, userID uint64, key string) (string, error) {
	row, err := a.db.Query("plugin_data").Where("plugin", "=", slug).Where("scope", "=", scope).Where("user_id", "=", userID).Where("data_key", "=", key).First(ctx, "data_value", "expires_at")
	if err != nil || row == nil {
		return "", err
	}
	exp := row.Time("expires_at")
	if exp.IsZero() && !row.Has("expires_at") {
		// expires_at=NULL 为永久数据。
	} else if !exp.IsZero() && !exp.After(a.now()) {
		_ = a.pluginDataDelete(ctx, slug, scope, userID, key)
		return "", nil
	}
	return row.Str("data_value"), nil
}

func (a *App) pluginDataSet(ctx context.Context, slug, scope string, userID uint64, key string, value any, ttl int) error {
	if !extIDPattern.MatchString(slug) || strings.HasPrefix(slug, "__") {
		return errors.New("invalid plugin namespace")
	}
	if utf8.RuneCountInString(key) == 0 || len(key) > 191 {
		return errors.New("invalid plugin data key")
	}
	stored, ok := value.(string)
	if !ok {
		var err error
		stored, err = jsonStringChecked(value)
		if err != nil {
			return err
		}
	}
	var expires any
	if ttl > 0 {
		expires = a.now().Add(time.Duration(ttl) * time.Second)
	}
	now := a.now()
	_, err := a.db.Query("plugin_data").Upsert(ctx, map[string]any{
		"plugin": slug, "scope": scope, "user_id": userID, "data_key": key, "data_value": stored,
		"expires_at": expires, "created_at": now, "updated_at": now,
	}, []string{"data_value", "expires_at", "updated_at"})
	return err
}

func (a *App) pluginDataDelete(ctx context.Context, slug, scope string, userID uint64, key string) error {
	_, err := a.db.Query("plugin_data").Where("plugin", "=", slug).Where("scope", "=", scope).Where("user_id", "=", userID).Where("data_key", "=", key).Delete(ctx)
	return err
}

func jsonStringChecked(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
