package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func resetSecretConfigEnvForTest(t *testing.T) {
	t.Helper()
	unsetEnvForTest(t,
		"MYBLOG_SECRET_KEY", "MYBLOG_SMTP_PASSWORD", "MYBLOG_ALIYUN_ACCESS_KEY_SECRET",
		"MYBLOG_QQ_APPKEY", "MYBLOG_QQ_SECRET",
	)
	t.Setenv("MYBLOG_DSN", "user:pass@tcp(127.0.0.1:3306)/blog?parseTime=true")
}

func TestLoadSecretKeyValidUnsetAndRawPluginSecrets(t *testing.T) {
	resetSecretConfigEnvForTest(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load without secrets: %v", err)
	}
	if cfg.SecretKey != "" || cfg.SMTPPassword != "" || cfg.AliyunAccessKeySecret != "" || cfg.QQAppKey != "" || cfg.QQSecret != "" {
		t.Fatalf("unset secret fields must stay empty: %#v", cfg)
	}

	validKeys := []struct{ name, key string }{
		{"minimum length", strings.Repeat("K", 32)},
		{"maximum length", strings.Repeat("K", 128)},
		{"symbols and spaces", "Correct-Horse_Battery!9 中文 key-0123"},
	}
	for _, tc := range validKeys {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MYBLOG_SECRET_KEY", tc.key)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load valid secret key: %v", err)
			}
			if cfg.SecretKey != tc.key {
				t.Fatalf("secret key mismatch: got len=%d want len=%d", len(cfg.SecretKey), len(tc.key))
			}
		})
	}

	t.Setenv("MYBLOG_SECRET_KEY", " persistent-secret-key-0123456789 ")
	t.Setenv("MYBLOG_SMTP_PASSWORD", " auth code with spaces ")
	t.Setenv("MYBLOG_ALIYUN_ACCESS_KEY_SECRET", "aliyun+secret/value==")
	t.Setenv("MYBLOG_QQ_APPKEY", "qq-app-key")
	t.Setenv("MYBLOG_QQ_SECRET", "qq-state-secret")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load plugin env secrets: %v", err)
	}
	if cfg.SMTPPassword != " auth code with spaces " || cfg.AliyunAccessKeySecret != "aliyun+secret/value==" || cfg.QQAppKey != "qq-app-key" || cfg.QQSecret != "qq-state-secret" {
		t.Fatalf("plugin env secrets must be preserved verbatim: %#v", cfg)
	}
}

func TestLoadRejectsInvalidSecretKeyWithoutLeakingValue(t *testing.T) {
	resetSecretConfigEnvForTest(t)
	valid := "s3cr3t-SecretKey-0123456789abcdef"
	cases := []struct {
		name string
		key  string
	}{
		{"too short", "s3cr3t-Short"},
		{"too long", valid + strings.Repeat("x", 129)},
		{"newline", valid + "\n"},
		{"carriage return", valid + "\r"},
		{"tab", valid + "\t"},
		{"escape", valid + "\x1b"},
		{"DEL", valid + "\x7f"},
		{"C1 control", valid + "\u0085"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MYBLOG_SECRET_KEY", tc.key)
			cfg, err := Load()
			if err == nil {
				t.Fatalf("invalid secret key accepted: len=%d", len(cfg.SecretKey))
			}
			if !strings.Contains(err.Error(), "MYBLOG_SECRET_KEY") {
				t.Fatalf("error should name the config key: %v", err)
			}
			if strings.Contains(err.Error(), "s3cr3t") {
				t.Fatalf("error leaked secret key value: %v", err)
			}
		})
	}
}

func TestValidateSecretKeyRejectsControlCharsAndInvalidUTF8(t *testing.T) {
	const valid = "s3cr3t-SecretKey-0123456789abcdef"
	if err := ValidateSecretKey(""); err != nil {
		t.Fatalf("empty secret key should fall back to DSN derivation: %v", err)
	}
	if err := ValidateSecretKey(valid); err != nil {
		t.Fatalf("valid secret key rejected: %v", err)
	}
	for _, bad := range []string{
		valid + "\x00",
		"\x00" + valid,
		valid + string([]byte{0xff}),
		valid + "\x1f",
		valid + "\u009f",
	} {
		err := ValidateSecretKey(bad)
		if err == nil {
			t.Fatalf("invalid secret key %q accepted", bad)
		}
		if strings.Contains(err.Error(), "s3cr3t") {
			t.Fatalf("error leaked secret key value: %v", err)
		}
	}
}

func TestLoadSecretKeyFromDotEnv(t *testing.T) {
	resetSecretConfigEnvForTest(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "myblog.env")
	const key = "dotenv-SecretKey-0123456789abcdef"
	content := "MYBLOG_SECRET_KEY='" + key + "'\n" +
		"MYBLOG_SMTP_PASSWORD='smtp-auth-code'\n" +
		"MYBLOG_ALIYUN_ACCESS_KEY_SECRET='aliyun-secret'\n" +
		"MYBLOG_QQ_APPKEY='qq-appkey'\n" +
		"MYBLOG_QQ_SECRET='qq-secret'\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadWithDotEnv(path, false)
	if err != nil {
		t.Fatalf("LoadWithDotEnv: %v", err)
	}
	if cfg.SecretKey != key || cfg.SMTPPassword != "smtp-auth-code" || cfg.AliyunAccessKeySecret != "aliyun-secret" || cfg.QQAppKey != "qq-appkey" || cfg.QQSecret != "qq-secret" {
		t.Fatalf("secret/env values from .env mismatch: %#v", cfg)
	}

	t.Setenv("MYBLOG_SECRET_KEY", "short")
	if _, err := LoadWithDotEnv(path, false); err == nil || strings.Contains(err.Error(), "short") {
		t.Fatalf("invalid system secret key must fail without echoing value, got %v", err)
	}
}

func TestEnvExampleSecretKeyPlaceholders(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", ".env.example"))
	if err != nil {
		t.Fatalf("read .env.example: %v", err)
	}
	values, err := ParseDotEnv(raw)
	if err != nil {
		t.Fatalf("parse .env.example: %v", err)
	}
	for _, key := range []string{"MYBLOG_SECRET_KEY", "MYBLOG_SMTP_PASSWORD", "MYBLOG_ALIYUN_ACCESS_KEY_SECRET", "MYBLOG_QQ_APPKEY", "MYBLOG_QQ_SECRET"} {
		if _, exists := values[key]; exists {
			t.Errorf(".env.example must keep %s commented as a placeholder", key)
		}
	}
	text := string(raw)
	for _, needle := range []string{"# MYBLOG_SECRET_KEY=", "# MYBLOG_SMTP_PASSWORD=", "# MYBLOG_ALIYUN_ACCESS_KEY_SECRET=", "# MYBLOG_QQ_APPKEY=", "# MYBLOG_QQ_SECRET=", "32-128"} {
		if !strings.Contains(text, needle) {
			t.Errorf(".env.example is missing %q", needle)
		}
	}
}
