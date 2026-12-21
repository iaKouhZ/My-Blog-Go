package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func resetConfigEnvForTest(t *testing.T) {
	t.Helper()
	unsetEnvForTest(t,
		"MYBLOG_PREFIX", "MYBLOG_ENV", "MYBLOG_ADDR", "MYBLOG_UPLOAD_DIR", "MYBLOG_PLUGIN_DIR",
		"MYBLOG_THEME_DIR", "MYBLOG_ASSET_DIR", "MYBLOG_BASE_PATH", "MYBLOG_INSTALL_LOCK",
		"MYBLOG_INSTALL_TOKEN", "MYBLOG_TRUSTED_KEY_DIR", "MYBLOG_SESSION_STORE", "MYBLOG_SAFE_MODE",
	)
	t.Setenv("MYBLOG_DSN", "user:pass@tcp(127.0.0.1:3306)/blog?parseTime=true")
}

func TestLoadInstallTokenValidAndUnset(t *testing.T) {
	resetConfigEnvForTest(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load without token: %v", err)
	}
	if cfg.InstallToken != "" {
		t.Fatalf("unset token must stay empty, got %q", cfg.InstallToken)
	}

	cases := []struct {
		name  string
		token string
	}{
		{"minimum length", "0123456789abcdef"},
		{"maximum length", strings.Repeat("T", 128)},
		{"symbols", "Correct-Horse_Battery!9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MYBLOG_INSTALL_TOKEN", tc.token)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load valid token: %v", err)
			}
			if cfg.InstallToken != tc.token {
				t.Fatalf("token mismatch: got %q want %q", cfg.InstallToken, tc.token)
			}
		})
	}
}

func TestLoadRejectsInvalidInstallTokenWithoutLeakingValue(t *testing.T) {
	resetConfigEnvForTest(t)
	valid := "s3cr3t-Token-0123456789"
	cases := []struct {
		name  string
		token string
	}{
		{"too short", "s3cr3t-Token-01"},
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
			t.Setenv("MYBLOG_INSTALL_TOKEN", tc.token)
			cfg, err := Load()
			if err == nil {
				t.Fatalf("invalid token accepted: %q", cfg.InstallToken)
			}
			if !strings.Contains(err.Error(), "MYBLOG_INSTALL_TOKEN") {
				t.Fatalf("error should name the config key: %v", err)
			}
			if strings.Contains(err.Error(), "s3cr3t") {
				t.Fatalf("error leaked token value: %v", err)
			}
		})
	}
}

// NUL 与非法 UTF-8 无法通过 Windows 进程环境表达，直接校验辅助函数以覆盖所有平台。
func TestValidateInstallTokenRejectsControlCharsAndInvalidUTF8(t *testing.T) {
	const valid = "s3cr3t-Token-0123456789"
	if err := ValidateInstallToken(""); err != nil {
		t.Fatalf("empty token should mean disabled: %v", err)
	}
	if err := ValidateInstallToken(valid); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	for _, bad := range []string{
		valid + "\x00",
		"\x00" + valid,
		valid + string([]byte{0xff}),
		valid + "\x1f",
		valid + "\u009f",
	} {
		err := ValidateInstallToken(bad)
		if err == nil {
			t.Fatalf("invalid token %q accepted", bad)
		}
		if strings.Contains(err.Error(), "s3cr3t") {
			t.Fatalf("error leaked token value: %v", err)
		}
	}
}

func TestLoadInstallTokenFromDotEnvAndInvalidFileRejected(t *testing.T) {
	resetConfigEnvForTest(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "myblog.env")
	const token = "dotenv-Install-Token-0123456789"
	if err := os.WriteFile(path, []byte("MYBLOG_INSTALL_TOKEN='"+token+"'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadWithDotEnv(path, false)
	if err != nil {
		t.Fatalf("LoadWithDotEnv valid token: %v", err)
	}
	if cfg.InstallToken != token {
		t.Fatalf("token from .env mismatch: got %q", cfg.InstallToken)
	}

	// 系统环境变量优先于 .env，且仍受同样的长度校验。
	t.Setenv("MYBLOG_INSTALL_TOKEN", "short")
	if _, err := LoadWithDotEnv(path, false); err == nil || strings.Contains(err.Error(), "short") {
		t.Fatalf("invalid system token must fail without echoing value, got %v", err)
	}
}

func TestEnvExampleInstallTokenIsCommentedPlaceholder(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", ".env.example"))
	if err != nil {
		t.Fatalf("read .env.example: %v", err)
	}
	values, err := ParseDotEnv(raw)
	if err != nil {
		t.Fatalf("parse .env.example: %v", err)
	}
	if _, exists := values["MYBLOG_INSTALL_TOKEN"]; exists {
		t.Fatal(".env.example must keep MYBLOG_INSTALL_TOKEN commented out by default")
	}
	text := string(raw)
	if !strings.Contains(text, "# MYBLOG_INSTALL_TOKEN=") {
		t.Fatal(".env.example is missing a commented MYBLOG_INSTALL_TOKEN placeholder")
	}
	if !strings.Contains(text, "16-128") {
		t.Fatal(".env.example should document the 16-128 token length requirement")
	}
}
