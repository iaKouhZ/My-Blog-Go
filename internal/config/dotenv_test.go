package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func unsetEnvForTest(t *testing.T, keys ...string) {
	t.Helper()
	for _, key := range keys {
		old, existed := os.LookupEnv(key)
		if err := os.Unsetenv(key); err != nil {
			t.Fatalf("unset %s: %v", key, err)
		}
		t.Cleanup(func() {
			if existed {
				_ = os.Setenv(key, old)
			} else {
				_ = os.Unsetenv(key)
			}
		})
	}
}

func TestParseDotEnvSupportedSyntax(t *testing.T) {
	raw := "\uFEFF# 注释\r\n" +
		"MYBLOG_PLAIN=hello world\r\n" +
		"MYBLOG_INLINE=value#keep # 行尾注释\r\n" +
		"MYBLOG_COMMENTED=value   # 注释\r\n" +
		"MYBLOG_SINGLE='a # b \\n 字面量' # comment\r\n" +
		"MYBLOG_DOUBLE=\"line1\\nline2\\t\\\"quoted\\\"\\\\tail\\path\" # comment\r\n" +
		"export MYBLOG_EXPORTED=exported\r\n" +
		"  MYBLOG_SPACED = spaced value  \r\n" +
		"MYBLOG_EMPTY=\r\n" +
		"MYBLOG_QUOTED_EMPTY=\"\"\r\n" +
		"MYBLOG_COMMENT_ONLY= # no value\r\n" +
		"MYBLOG_DUP=first\r\n" +
		"MYBLOG_DUP=second\r\n" +
		"MYBLOG_HASH=abc#def\r\n"
	got, err := ParseDotEnv([]byte(raw))
	if err != nil {
		t.Fatalf("ParseDotEnv: %v", err)
	}
	want := map[string]string{
		"MYBLOG_PLAIN":        "hello world",
		"MYBLOG_INLINE":       "value#keep",
		"MYBLOG_COMMENTED":    "value",
		"MYBLOG_SINGLE":       `a # b \n 字面量`,
		"MYBLOG_DOUBLE":       "line1\nline2\t\"quoted\"\\tail\\path",
		"MYBLOG_EXPORTED":     "exported",
		"MYBLOG_SPACED":       "spaced value",
		"MYBLOG_EMPTY":        "",
		"MYBLOG_QUOTED_EMPTY": "",
		"MYBLOG_COMMENT_ONLY": "",
		"MYBLOG_DUP":          "second",
		"MYBLOG_HASH":         "abc#def",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsed values mismatch\n got=%#v\nwant=%#v", got, want)
	}
}

func TestParseDotEnvRejectsInvalidInputWithoutLeakingValues(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"missing equals", "MYBLOG_DSN super-secret-no-equals"},
		{"invalid key", "BAD-KEY=secret-value"},
		{"non MYBLOG key", "PATH=/secret/value"},
		{"unterminated double quote", `MYBLOG_DSN="super-secret-double`},
		{"unterminated single quote", "MYBLOG_DSN='super-secret-single"},
		{"trailing junk after double quote", `MYBLOG_DSN="ok"super-secret-junk`},
		{"trailing junk after single quote", "MYBLOG_DSN='ok'super-secret-junk"},
		{"dangling escape", `MYBLOG_DSN="super-secret-dangling\`},
		{"NUL byte", "MYBLOG_DSN=super-secret\x00value"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseDotEnv([]byte(tc.raw))
			if err == nil {
				t.Fatal("invalid input accepted")
			}
			for _, leaked := range []string{"super-secret", "secret-value", "/secret/value"} {
				if strings.Contains(err.Error(), leaked) {
					t.Fatalf("error leaked configuration value: %v", err)
				}
			}
		})
	}
	if _, err := ParseDotEnv([]byte{0xff, 0xfe, 'A'}); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	oversized := append([]byte("MYBLOG_DSN=x\n#"), make([]byte, maxDotEnvBytes+1)...)
	oversized = append(oversized, '\n')
	if _, err := ParseDotEnv(oversized); err == nil {
		t.Fatal("oversized content accepted")
	}
}

func TestLoadDotEnvPrecedenceOptionalAndAtomicity(t *testing.T) {
	keys := []string{"MYBLOG_DOTENV_TEST_A", "MYBLOG_DOTENV_TEST_B", "MYBLOG_DOTENV_TEST_C", "MYBLOG_DOTENV_TEST_D", "MYBLOG_DOTENV_TEST_E"}
	unsetEnvForTest(t, keys...)
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("MYBLOG_DOTENV_TEST_A=from-file\nMYBLOG_DOTENV_TEST_B=from-file\nMYBLOG_DOTENV_TEST_C=\n")
	t.Setenv("MYBLOG_DOTENV_TEST_B", "from-process")
	if err := LoadDotEnv(path, false); err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := os.Getenv("MYBLOG_DOTENV_TEST_A"); got != "from-file" {
		t.Fatalf("A=%q want from-file", got)
	}
	if got := os.Getenv("MYBLOG_DOTENV_TEST_B"); got != "from-process" {
		t.Fatalf("system environment must win, B=%q", got)
	}
	if got, exists := os.LookupEnv("MYBLOG_DOTENV_TEST_C"); !exists || got != "" {
		t.Fatalf("explicit empty value not materialized: %q exists=%v", got, exists)
	}
	// 一旦键已存在（来自系统环境或首次 .env），再次加载不覆盖。
	write("MYBLOG_DOTENV_TEST_A=changed\nMYBLOG_DOTENV_TEST_D=new\n")
	if err := LoadDotEnv(path, false); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := os.Getenv("MYBLOG_DOTENV_TEST_A"); got != "from-file" {
		t.Fatalf("existing value overwritten: %q", got)
	}
	if got := os.Getenv("MYBLOG_DOTENV_TEST_D"); got != "new" {
		t.Fatalf("new key not loaded: %q", got)
	}
	if err := LoadDotEnv(filepath.Join(dir, "missing.env"), true); err != nil {
		t.Fatalf("optional missing file should be ignored: %v", err)
	}
	if err := LoadDotEnv(filepath.Join(dir, "missing.env"), false); err == nil {
		t.Fatal("explicit missing file must error")
	}
	// 任一非法键使整份文件不生效（解析先于写入）。
	write("MYBLOG_DOTENV_TEST_E=must-not-apply\nPATH=/unexpected\n")
	if err := LoadDotEnv(path, false); err == nil {
		t.Fatal("invalid key should fail the file")
	}
	if _, exists := os.LookupEnv("MYBLOG_DOTENV_TEST_E"); exists {
		t.Fatal("partially applied env from invalid file")
	}
	if err := LoadDotEnv(dir, false); err == nil {
		t.Fatal("directory accepted as .env")
	}
	write("MYBLOG_DOTENV_TEST_E=" + strings.Repeat("x", maxDotEnvBytes+1))
	if err := LoadDotEnv(path, false); err == nil {
		t.Fatal("oversized .env accepted")
	}
}

func TestLoadWithDotEnvPopulatesAllRuntimeConfig(t *testing.T) {
	keys := []string{
		"MYBLOG_DSN", "MYBLOG_PREFIX", "MYBLOG_ENV", "MYBLOG_ADDR", "MYBLOG_UPLOAD_DIR", "MYBLOG_PLUGIN_DIR",
		"MYBLOG_THEME_DIR", "MYBLOG_ASSET_DIR", "MYBLOG_BASE_PATH", "MYBLOG_INSTALL_LOCK", "MYBLOG_TRUSTED_KEY_DIR",
		"MYBLOG_SESSION_STORE", "MYBLOG_SAFE_MODE", "MYBLOG_INIT_PASSWORD",
	}
	unsetEnvForTest(t, keys...)
	path := filepath.Join(t.TempDir(), "myblog.env")
	content := strings.Join([]string{
		"MYBLOG_DSN='user:p@ss@tcp(127.0.0.1:3306)/blog?parseTime=true'",
		"MYBLOG_PREFIX='env_'",
		"MYBLOG_ENV=development",
		"MYBLOG_ADDR=127.0.0.1:18090",
		"MYBLOG_UPLOAD_DIR='var/uploads'",
		"MYBLOG_PLUGIN_DIR='var/plugins'",
		"MYBLOG_THEME_DIR='var/themes'",
		"MYBLOG_ASSET_DIR='var/assets'",
		"MYBLOG_BASE_PATH=/blog",
		"MYBLOG_INSTALL_LOCK='var/installed.lock'",
		"MYBLOG_TRUSTED_KEY_DIR='var/trusted'",
		"MYBLOG_SESSION_STORE=memory",
		"MYBLOG_SAFE_MODE=1",
		"MYBLOG_INIT_PASSWORD='Init#Password9x'",
	}, "\n")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	// 系统环境变量优先于 .env。
	t.Setenv("MYBLOG_ADDR", "127.0.0.1:19999")
	cfg, err := LoadWithDotEnv(path, false)
	if err != nil {
		t.Fatalf("LoadWithDotEnv: %v", err)
	}
	want := Config{
		DSN: "user:p@ss@tcp(127.0.0.1:3306)/blog?parseTime=true", Prefix: "env_", Env: "development",
		Addr: "127.0.0.1:19999", UploadDir: "var/uploads", PluginDir: "var/plugins", ThemeDir: "var/themes",
		AssetDir: "var/assets", BasePath: "/blog", InstallLock: "var/installed.lock", TrustedKeyDir: "var/trusted",
		SessionStore: "memory", SafeMode: true,
	}
	if cfg != want {
		t.Fatalf("config from .env mismatch\n got=%#v\nwant=%#v", cfg, want)
	}
	if got := os.Getenv("MYBLOG_INIT_PASSWORD"); got != "Init#Password9x" {
		t.Fatalf("init password not loaded for CLI: %q", got)
	}
	// path="" 禁用文件加载，回归纯进程环境模式。
	if err := os.Unsetenv("MYBLOG_DSN"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MYBLOG_DSN", "user:pass@tcp(127.0.0.1:3306)/direct")
	direct, err := LoadWithDotEnv("", false)
	if err != nil || direct.DSN != "user:pass@tcp(127.0.0.1:3306)/direct" {
		t.Fatalf("disabled env file must use process env: cfg=%#v err=%v", direct.DSN, err)
	}
	if err := os.Unsetenv("MYBLOG_DSN"); err != nil {
		t.Fatal(err)
	}
	// 默认 .env 不存在可忽略；显式指定不存在配置路径必须失败。
	if _, err := LoadWithDotEnv(filepath.Join(t.TempDir(), "absent.env"), true); err == nil || !strings.Contains(err.Error(), "MYBLOG_DSN") {
		t.Fatalf("missing optional file should fall through to missing DSN error, got %v", err)
	}
	if _, err := LoadWithDotEnv(filepath.Join(t.TempDir(), "absent.env"), false); err == nil {
		t.Fatal("explicit missing env path accepted")
	}
}

func TestDotEnvExampleParses(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", ".env.example"))
	if err != nil {
		t.Fatalf("read .env.example: %v", err)
	}
	values, err := ParseDotEnv(raw)
	if err != nil {
		t.Fatalf("parse .env.example: %v", err)
	}
	for _, key := range []string{
		"MYBLOG_DSN", "MYBLOG_PREFIX", "MYBLOG_ENV", "MYBLOG_ADDR", "MYBLOG_UPLOAD_DIR", "MYBLOG_PLUGIN_DIR",
		"MYBLOG_THEME_DIR", "MYBLOG_ASSET_DIR", "MYBLOG_BASE_PATH", "MYBLOG_INSTALL_LOCK", "MYBLOG_TRUSTED_KEY_DIR",
		"MYBLOG_SESSION_STORE", "MYBLOG_SAFE_MODE",
	} {
		if _, exists := values[key]; !exists {
			t.Errorf(".env.example is missing %s", key)
		}
	}
	if strings.Contains(values["MYBLOG_DSN"], "请") || !strings.Contains(values["MYBLOG_DSN"], "user:password@") {
		t.Errorf("example DSN should remain an obvious placeholder")
	}
	if _, exists := values["MYBLOG_INIT_PASSWORD"]; exists {
		t.Error("example must not ship an actual init password")
	}
}
