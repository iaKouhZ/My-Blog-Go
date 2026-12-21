package app

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"myblog/internal/config"
)

func testSecretApp() *App {
	return &App{cfg: config.Config{
		SecretKey: strings.Repeat("K", 32),
		DSN:       "user:pass@tcp(127.0.0.1:3306)/blog?parseTime=true",
	}}
}

func TestSensitiveOptionClassification(t *testing.T) {
	sensitive := []string{
		"plugin_smtp-mailer_password",
		"plugin_aliyun-sms_access_key_secret",
		"plugin_qq-login_appkey",
		"plugin_qq-login_secret",
		"plugin_custom_password",
		"plugin_custom_secret",
		"plugin_custom_appkey",
		"plugin_custom_token",
		"plugin_custom_Password",
	}
	for _, key := range sensitive {
		if !isSensitiveOptionKey(key) {
			t.Errorf("%q must be treated as sensitive", key)
		}
	}
	nonSensitive := []string{
		"plugin_smtp-mailer_host",
		"plugin_qq-login_appid",
		"plugin_custom_key",
		"plugin_password",
		"active_theme",
		"img_ext_hosts",
	}
	for _, key := range nonSensitive {
		if isSensitiveOptionKey(key) {
			t.Errorf("%q must not be treated as sensitive", key)
		}
	}
}

func TestOptionEncryptionRoundTripLegacyAndFailClose(t *testing.T) {
	app := testSecretApp()
	keys := []string{
		"plugin_smtp-mailer_password",
		"plugin_aliyun-sms_access_key_secret",
		"plugin_qq-login_appkey",
		"plugin_qq-login_secret",
		"plugin_custom_password",
	}
	encrypted := map[string]string{}
	for _, key := range keys {
		plaintext := "secret-value-for-" + key
		stored, err := app.encryptOptionValue(key, plaintext)
		if err != nil {
			t.Fatalf("encrypt %s: %v", key, err)
		}
		if !strings.HasPrefix(stored, optionCipherPrefix) {
			t.Fatalf("%s ciphertext missing version prefix: %q", key, stored)
		}
		if strings.Contains(stored, plaintext) {
			t.Fatalf("%s ciphertext contains plaintext", key)
		}
		got, err := app.decryptOptionValue(key, stored)
		if err != nil || got != plaintext {
			t.Fatalf("decrypt %s: got=%q err=%v want %q", key, got, err, plaintext)
		}
		again, err := app.encryptOptionValue(key, plaintext)
		if err != nil || again == stored {
			t.Fatalf("%s must use a fresh random nonce per encryption", key)
		}
		encrypted[key] = stored
	}

	// 密文 AAD 绑定键名：把某键的密文挪到另一敏感键不能解密。
	if got, err := app.decryptOptionValue(keys[1], encrypted[keys[0]]); err == nil || got != "" {
		t.Fatalf("ciphertext reused across option keys must fail closed: got=%q err=%v", got, err)
	}

	// 历史明文在迁移过渡期原样读取，但新写入必须是密文。
	for _, key := range keys {
		legacy := "legacy-plain-" + key
		got, err := app.decryptOptionValue(key, legacy)
		if err != nil || got != legacy {
			t.Fatalf("legacy plaintext %s rejected: got=%q err=%v", key, got, err)
		}
	}

	// 解密失败 fail-close：返回空值并报错，绝不把密文当明文返回。
	corruptions := []string{
		"enc:v1:not-base64***",
		"enc:v1:AAAA",
		optionCipherPrefix + "AAAA",
	}
	tampered := encrypted[keys[0]]
	if tampered[len(tampered)-1] == 'A' {
		tampered = tampered[:len(tampered)-1] + "B"
	} else {
		tampered = tampered[:len(tampered)-1] + "A"
	}
	corruptions = append(corruptions, tampered)
	for _, bad := range corruptions {
		got, err := app.decryptOptionValue(keys[0], bad)
		if err == nil {
			t.Fatalf("corrupt ciphertext %q accepted as %q", bad, got)
		}
		if got != "" {
			t.Fatalf("fail-close violated: got %q for corrupt ciphertext", got)
		}
		if strings.Contains(err.Error(), "enc:v1:") {
			t.Fatalf("error leaked ciphertext prefix: %v", err)
		}
	}

	// 密钥材料不同（SecretKey 变化、DSN 变化、SecretKey 优先于 DSN）必须互不兼容。
	other := &App{cfg: config.Config{SecretKey: strings.Repeat("S", 32), DSN: app.cfg.DSN}}
	if _, err := other.decryptOptionValue(keys[0], encrypted[keys[0]]); err == nil {
		t.Fatal("ciphertext decrypted under a different secret key")
	}
	dsnA := &App{cfg: config.Config{DSN: "dsn-a"}}
	dsnB := &App{cfg: config.Config{DSN: "dsn-b"}}
	fromDSN, err := dsnA.encryptOptionValue(keys[0], "from-dsn")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := dsnA.decryptOptionValue(keys[0], fromDSN); err != nil || got != "from-dsn" {
		t.Fatalf("DSN-derived key round trip failed: got=%q err=%v", got, err)
	}
	if _, err := dsnB.decryptOptionValue(keys[0], fromDSN); err == nil {
		t.Fatal("DSN-derived ciphertext decrypted under a different DSN")
	}
	explicit := &App{cfg: config.Config{SecretKey: strings.Repeat("K", 32), DSN: "dsn-a"}}
	if _, err := explicit.decryptOptionValue(keys[0], fromDSN); err == nil {
		t.Fatal("DSN-derived ciphertext decrypted when SecretKey is set")
	}

	// 非敏感键与空值不加密。
	plain, err := app.encryptOptionValue("plugin_smtp-mailer_host", "smtp.example.com")
	if err != nil || plain != "smtp.example.com" {
		t.Fatalf("non-sensitive option must stay plaintext: %q err=%v", plain, err)
	}
	empty, err := app.encryptOptionValue(keys[0], "")
	if err != nil || empty != "" {
		t.Fatalf("empty sensitive option must stay empty: %q err=%v", empty, err)
	}
}

func TestPluginEnvSecretPrecedenceAndEnvProvidedPages(t *testing.T) {
	app := testSecretApp()
	app.cfg.SMTPPassword = "env-smtp-password"
	app.cfg.AliyunAccessKeySecret = "env-aliyun-secret"
	app.cfg.QQAppKey = "env-qq-appkey"
	app.cfg.QQSecret = "env-qq-secret"
	opts := map[string]string{
		"plugin_smtp-mailer_password":         "db-smtp-password",
		"plugin_aliyun-sms_access_key_secret": "db-aliyun-secret",
		"plugin_qq-login_appkey":              "db-qq-appkey",
		"plugin_qq-login_secret":              "db-qq-secret",
		"plugin_qq-login_appid":               "123456",
		"plugin_qq-login_domain":              "https://blog.example.com",
	}
	s := &reqState{app: app, opts: opts}

	cases := []struct{ slug, key, want string }{
		{"smtp-mailer", "password", "env-smtp-password"},
		{"aliyun-sms", "access_key_secret", "env-aliyun-secret"},
		{"qq-login", "appkey", "env-qq-appkey"},
		{"qq-login", "secret", "env-qq-secret"},
	}
	for _, tc := range cases {
		if got := s.pluginOption(tc.slug, tc.key, "fallback"); got != tc.want {
			t.Errorf("pluginOption(%s,%s)=%q want env value %q", tc.slug, tc.key, got, tc.want)
		}
	}
	_, appkey, _ := s.qqConfig()
	if appkey != "env-qq-appkey" {
		t.Fatalf("qqConfig appkey=%q want env value", appkey)
	}
	// 环境变量覆盖时 qqSecret 直接返回且不访问数据库、不覆盖内存快照中的旧值。
	secret, err := s.qqSecret()
	if err != nil || secret != "env-qq-secret" {
		t.Fatalf("qqSecret=%q err=%v want env value", secret, err)
	}
	if opts["plugin_qq-login_secret"] != "db-qq-secret" {
		t.Fatalf("env override must not rewrite stored snapshot: %q", opts["plugin_qq-login_secret"])
	}

	// 环境变量未设置时回退数据库快照值；qqSecret 同样不需要数据库即可返回已存值。
	plain := &App{cfg: config.Config{}}
	plainState := &reqState{app: plain, opts: opts}
	if got := plainState.pluginOption("smtp-mailer", "password", ""); got != "db-smtp-password" {
		t.Fatalf("fallback to stored option failed: %q", got)
	}
	if secret, err := plainState.qqSecret(); err != nil || secret != "db-qq-secret" {
		t.Fatalf("qqSecret without env should return stored value: %q err=%v", secret, err)
	}

	// 后台设置页显示环境变量来源且不回显任何密钥值。
	state := func() *reqState {
		req := httptest.NewRequest(http.MethodGet, "/admin/plugin/page", nil)
		return &reqState{app: app, r: req, ctx: req.Context(), opts: opts, cache: map[string]any{}, sess: &Session{}}
	}
	smtpPage := app.pluginPageSMTP(state())
	if !strings.Contains(smtpPage, "已由环境变量提供") || strings.Contains(smtpPage, "env-smtp-password") || strings.Contains(smtpPage, "db-smtp-password") {
		t.Fatalf("SMTP page must show env-provided marker without echoing secret")
	}
	aliyunPage := app.pluginPageAliyun(state())
	if !strings.Contains(aliyunPage, "已由环境变量提供") || strings.Contains(aliyunPage, "env-aliyun-secret") || strings.Contains(aliyunPage, "db-aliyun-secret") {
		t.Fatalf("Aliyun page must show env-provided marker without echoing secret")
	}
	qqPage := app.pluginPageQQ(state())
	if !strings.Contains(qqPage, "已由环境变量提供") || strings.Contains(qqPage, "env-qq-appkey") || strings.Contains(qqPage, "env-qq-secret") || strings.Contains(qqPage, "db-qq-appkey") || strings.Contains(qqPage, "db-qq-secret") {
		t.Fatalf("QQ page must show env-provided marker without echoing secret")
	}
}

func TestVerifyCodeHMACTagLegacyAndDomainSeparation(t *testing.T) {
	app := testSecretApp()
	const code = "123456"
	tag := app.verifyCodeTag(code)
	if len(tag) != 8 || !isVerifyCodeTag(tag) {
		t.Fatalf("tag must be 8 lowercase hex chars: %q", tag)
	}
	if tag == code || strings.Contains(tag, code) {
		t.Fatalf("tag must not embed plaintext code: %q", tag)
	}
	// 标签为 HMAC-SHA256(key=域分离密钥, code) 的前 8 位十六进制。
	mac := hmac.New(sha256.New, app.verifyCodeKey())
	mac.Write([]byte(code))
	expected := hex.EncodeToString(mac.Sum(nil))[:8]
	if tag != expected {
		t.Fatalf("tag=%q want HMAC-SHA256 prefix %q", tag, expected)
	}
	if app.verifyCodeTag("123457") == tag {
		t.Fatal("different codes must map to different tags")
	}
	if !app.verifyCodeMatches(tag, code) {
		t.Fatal("new tag did not match its code")
	}
	if app.verifyCodeMatches(tag, "654321") {
		t.Fatal("new tag matched a wrong code")
	}
	// 历史 6 位明文行的迁移兼容校验。
	if !app.verifyCodeMatches("123456", "123456") {
		t.Fatal("legacy 6-digit plaintext row did not match")
	}
	if app.verifyCodeMatches("123456", "123457") {
		t.Fatal("legacy plaintext row matched wrong code")
	}
	for _, bad := range []string{"", "12345", "1234567", "12345a", "enc:v1:00000000"} {
		if app.verifyCodeMatches(bad, code) {
			t.Fatalf("unexpected match for malformed stored value %q", bad)
		}
	}

	// 不同根密钥、不同密钥来源（SecretKey vs DSN）必须产生不同标签且互不通过。
	other := &App{cfg: config.Config{SecretKey: strings.Repeat("S", 32)}}
	if other.verifyCodeTag(code) == tag || other.verifyCodeMatches(tag, code) {
		t.Fatal("tag verified under a different secret key")
	}
	dsnA := &App{cfg: config.Config{DSN: "dsn-a"}}
	dsnB := &App{cfg: config.Config{DSN: "dsn-b"}}
	tagA := dsnA.verifyCodeTag(code)
	if tagA != dsnA.verifyCodeTag(code) {
		t.Fatal("DSN-derived tag must be deterministic")
	}
	tagB := dsnB.verifyCodeTag(code)
	if tagA == tagB || tagA == tag {
		t.Fatal("DSN-derived tags must differ across DSN and from SecretKey")
	}

	// 域分离：验证码密钥与 options 加密密钥不同，且不是直接用根材料做 HMAC。
	if bytes.Equal(app.verifyCodeKey(), app.optionEncryptionKey()) {
		t.Fatal("verify-code key and options encryption key must be domain-separated")
	}
	rawMAC := hmac.New(sha256.New, []byte(app.cfg.SecretKey))
	rawMAC.Write([]byte(code))
	if tag == hex.EncodeToString(rawMAC.Sum(nil))[:8] {
		t.Fatal("tag must not use raw material without domain separation")
	}
}
