// Package config 读取运行环境。敏感配置来自进程环境或本地 .env（由入口加载），不写入代码或数据库。
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Config 是单进程运行所需的全部启动配置。
type Config struct {
	DSN           string
	Prefix        string
	Env           string
	Addr          string
	UploadDir     string
	PluginDir     string
	ThemeDir      string
	AssetDir      string
	BasePath      string
	InstallLock   string
	InstallToken  string
	TrustedKeyDir string
	SessionStore  string
	SafeMode      bool
	// SecretKey 是 options 敏感值加密与验证码标签的根密钥；为空时由 DSN 域分离派生。
	SecretKey             string
	SMTPPassword          string
	AliyunAccessKeySecret string
	QQAppKey              string
	QQSecret              string
}

var prefixPattern = regexp.MustCompile(`^[A-Za-z0-9_]{1,32}$`)

// Load 从当前进程的 MYBLOG_* 环境变量解析配置；缺少 DSN 时返回可操作的错误。
// 命令行入口会先调用 LoadWithDotEnv 把 .env 中未被系统环境覆盖的键载入进程环境。
func Load() (Config, error) {
	cfg := Config{
		DSN:           strings.TrimSpace(os.Getenv("MYBLOG_DSN")),
		Prefix:        strings.TrimSpace(os.Getenv("MYBLOG_PREFIX")),
		Env:           strings.ToLower(strings.TrimSpace(os.Getenv("MYBLOG_ENV"))),
		Addr:          strings.TrimSpace(os.Getenv("MYBLOG_ADDR")),
		UploadDir:     strings.TrimSpace(os.Getenv("MYBLOG_UPLOAD_DIR")),
		PluginDir:     strings.TrimSpace(os.Getenv("MYBLOG_PLUGIN_DIR")),
		ThemeDir:      strings.TrimSpace(os.Getenv("MYBLOG_THEME_DIR")),
		AssetDir:      strings.TrimSpace(os.Getenv("MYBLOG_ASSET_DIR")),
		BasePath:      strings.TrimSpace(os.Getenv("MYBLOG_BASE_PATH")),
		InstallLock:   strings.TrimSpace(os.Getenv("MYBLOG_INSTALL_LOCK")),
		InstallToken:  os.Getenv("MYBLOG_INSTALL_TOKEN"),
		TrustedKeyDir: strings.TrimSpace(os.Getenv("MYBLOG_TRUSTED_KEY_DIR")),
		SessionStore:  strings.ToLower(strings.TrimSpace(os.Getenv("MYBLOG_SESSION_STORE"))),
		SafeMode:      os.Getenv("MYBLOG_SAFE_MODE") == "1",
		// 敏感配置保留原始值，避免口令中的空白被误裁剪；前置校验不满足即启动失败。
		SecretKey:             os.Getenv("MYBLOG_SECRET_KEY"),
		SMTPPassword:          os.Getenv("MYBLOG_SMTP_PASSWORD"),
		AliyunAccessKeySecret: os.Getenv("MYBLOG_ALIYUN_ACCESS_KEY_SECRET"),
		QQAppKey:              os.Getenv("MYBLOG_QQ_APPKEY"),
		QQSecret:              os.Getenv("MYBLOG_QQ_SECRET"),
	}
	if cfg.DSN == "" {
		return Config{}, errors.New("MYBLOG_DSN 未配置")
	}
	if cfg.Prefix == "" {
		cfg.Prefix = "cb_"
	}
	if !prefixPattern.MatchString(cfg.Prefix) {
		return Config{}, fmt.Errorf("MYBLOG_PREFIX 只允许字母、数字与下划线")
	}
	if cfg.Env == "" {
		cfg.Env = "production"
	}
	if cfg.Env != "production" && cfg.Env != "development" {
		return Config{}, fmt.Errorf("MYBLOG_ENV 只能为 production 或 development")
	}
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:8080"
	}
	if cfg.UploadDir == "" {
		cfg.UploadDir = "uploads"
	}
	if cfg.PluginDir == "" {
		cfg.PluginDir = "plugins"
	}
	if cfg.ThemeDir == "" {
		cfg.ThemeDir = filepath.FromSlash("web/themes")
	}
	if cfg.AssetDir == "" {
		cfg.AssetDir = "assets"
	}
	if cfg.InstallLock == "" {
		cfg.InstallLock = filepath.Join(filepath.Dir(filepath.Clean(cfg.UploadDir)), ".myblog-installed")
	}
	cfg.BasePath = strings.TrimRight(cfg.BasePath, "/")
	if cfg.BasePath != "" && (!strings.HasPrefix(cfg.BasePath, "/") || strings.Contains(cfg.BasePath, "..") || strings.Contains(cfg.BasePath, "\\")) {
		return Config{}, fmt.Errorf("MYBLOG_BASE_PATH 必须为空或以 / 开头的安全路径")
	}
	if cfg.SessionStore == "" {
		cfg.SessionStore = "mysql"
	}
	if cfg.SessionStore != "mysql" && cfg.SessionStore != "memory" {
		return Config{}, errors.New("MYBLOG_SESSION_STORE 只能为 mysql 或 memory")
	}
	if err := ValidateInstallToken(cfg.InstallToken); err != nil {
		return Config{}, err
	}
	if err := ValidateSecretKey(cfg.SecretKey); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// ValidateSecretKey 校验可选的 MYBLOG_SECRET_KEY：空值表示改用 DSN 派生；
// 非空值须为 32-128 字节的合法 UTF-8 且不含控制字符，错误信息不回显密钥值。
func ValidateSecretKey(key string) error {
	if key == "" {
		return nil
	}
	if len(key) < 32 || len(key) > 128 {
		return errors.New("MYBLOG_SECRET_KEY 长度须为 32-128 字节")
	}
	if !utf8.ValidString(key) {
		return errors.New("MYBLOG_SECRET_KEY 不是合法 UTF-8")
	}
	for _, r := range key {
		if unicode.IsControl(r) {
			return errors.New("MYBLOG_SECRET_KEY 不能包含控制字符")
		}
	}
	return nil
}

// ValidateInstallToken 校验 Web 初始化令牌：空值表示关闭 Web 初始化入口；
// 非空值须为 16-128 字节的合法 UTF-8 且不含控制字符，错误信息不回显令牌值。
func ValidateInstallToken(token string) error {
	if token == "" {
		return nil
	}
	if len(token) < 16 || len(token) > 128 {
		return errors.New("MYBLOG_INSTALL_TOKEN 长度须为 16-128 位")
	}
	if !utf8.ValidString(token) {
		return errors.New("MYBLOG_INSTALL_TOKEN 不是合法 UTF-8")
	}
	for _, r := range token {
		if unicode.IsControl(r) {
			return errors.New("MYBLOG_INSTALL_TOKEN 不能包含控制字符")
		}
	}
	return nil
}

// IsProduction 表明是否处于生产错误处理模式。
func (c Config) IsProduction() bool { return c.Env != "development" }
