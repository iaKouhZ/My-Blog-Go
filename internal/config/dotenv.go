package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

const maxDotEnvBytes = 256 << 10

var envFileKeyPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ParseDotEnv 解析 UTF-8 .env 文本，只接受 MYBLOG_* 键，返回最终生效的键值（重复键后者覆盖前者）。
// 支持注释、空行、可选 export 前缀、单/双引号、双引号转义及未加引号值的行尾注释；不做变量插值。
func ParseDotEnv(raw []byte) (map[string]string, error) {
	out := map[string]string{}
	if len(raw) > maxDotEnvBytes {
		return nil, fmt.Errorf(".env 文件超过 %d 字节上限", maxDotEnvBytes)
	}
	if !utf8.Valid(raw) {
		return nil, errors.New(".env 文件不是合法 UTF-8")
	}
	source := strings.TrimPrefix(string(raw), "\uFEFF")
	if strings.ContainsRune(source, '\x00') {
		return nil, errors.New(".env 文件包含 NUL 字符")
	}
	source = strings.ReplaceAll(source, "\r\n", "\n")
	lines := strings.Split(source, "\n")
	for idx, rawLine := range lines {
		lineNo := idx + 1
		line := strings.TrimSuffix(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "export") && len(trimmed) > len("export") && (trimmed[len("export")] == ' ' || trimmed[len("export")] == '\t') {
			trimmed = strings.TrimSpace(trimmed[len("export"):])
		}
		eq := strings.IndexByte(trimmed, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("第 %d 行：缺少合法的 KEY=VALUE 结构", lineNo)
		}
		key := strings.TrimSpace(trimmed[:eq])
		if !envFileKeyPattern.MatchString(key) {
			return nil, fmt.Errorf("第 %d 行：配置键名非法", lineNo)
		}
		if !strings.HasPrefix(key, "MYBLOG_") {
			return nil, fmt.Errorf("第 %d 行：%s 不是允许的 MYBLOG_* 配置键", lineNo, key)
		}
		value, err := parseDotEnvValue(trimmed[eq+1:])
		if err != nil {
			return nil, fmt.Errorf("第 %d 行（%s）：%w", lineNo, key, err)
		}
		out[key] = value
	}
	return out, nil
}

func parseDotEnvValue(raw string) (string, error) {
	s := strings.TrimLeft(raw, " \t")
	if s == "" {
		return "", nil
	}
	switch s[0] {
	case '\'':
		end := strings.IndexByte(s[1:], '\'')
		if end < 0 {
			return "", errors.New("单引号未闭合")
		}
		value := s[1 : 1+end]
		if !validDotEnvTail(s[2+end:]) {
			return "", errors.New("闭合引号后只能有空白或 # 注释")
		}
		return value, nil
	case '"':
		var b strings.Builder
		closed := -1
		for i := 1; i < len(s); i++ {
			c := s[i]
			if c == '"' {
				closed = i
				break
			}
			if c != '\\' {
				b.WriteByte(c)
				continue
			}
			if i+1 >= len(s) {
				return "", errors.New("双引号字符串以反斜杠结尾")
			}
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '\\', '"':
				b.WriteByte(s[i])
			default:
				// 未知转义原样保留，避免破坏未加双反斜杠的 Windows 路径等普通值。
				b.WriteByte('\\')
				b.WriteByte(s[i])
			}
		}
		if closed < 0 {
			return "", errors.New("双引号未闭合")
		}
		if !validDotEnvTail(s[closed+1:]) {
			return "", errors.New("闭合引号后只能有空白或 # 注释")
		}
		return b.String(), nil
	default:
		value := strings.TrimRight(s, " \t")
		for i := 0; i < len(value); i++ {
			if value[i] == '#' && (i == 0 || value[i-1] == ' ' || value[i-1] == '\t') {
				value = strings.TrimRight(value[:i], " \t")
				break
			}
		}
		return value, nil
	}
}

func validDotEnvTail(rest string) bool {
	tail := strings.TrimLeft(rest, " \t")
	return tail == "" || tail[0] == '#'
}

// LoadDotEnv 读取 .env 并把其中尚未存在于进程环境的键写入环境（系统环境优先，重复键以文件最后值为准）。
// optional 为 true 时仅忽略“文件不存在”；存在但不可读、非普通文件、超限或语法错误一律 fail-closed。
func LoadDotEnv(path string, optional bool) error {
	if strings.TrimSpace(path) == "" {
		return errors.New(".env 文件路径为空；禁用加载时不应调用 LoadDotEnv")
	}
	f, err := os.Open(path) // #nosec G304 -- 路径由部署方通过 -env-file 参数显式指定，不来自外部请求输入
	if err != nil {
		if optional && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("读取 .env 失败：%w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("检查 .env 失败：%w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New(".env 必须是普通文件")
	}
	if info.Size() > maxDotEnvBytes {
		return fmt.Errorf(".env 文件超过 %d 字节上限", maxDotEnvBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxDotEnvBytes+1))
	if err != nil {
		return fmt.Errorf("读取 .env 失败：%w", err)
	}
	if len(raw) > maxDotEnvBytes {
		return fmt.Errorf(".env 文件超过 %d 字节上限", maxDotEnvBytes)
	}
	values, err := ParseDotEnv(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	applied := make([]string, 0, len(values))
	for key, value := range values {
		if _, exists := os.LookupEnv(key); exists {
			continue
		}
		if err := os.Setenv(key, value); err != nil {
			for _, done := range applied {
				_ = os.Unsetenv(done)
			}
			return fmt.Errorf("应用 .env 配置 %s 失败：%w", key, err)
		}
		applied = append(applied, key)
	}
	return nil
}

// LoadWithDotEnv 先加载可选 .env，再按系统环境 > .env > 默认值解析配置；path 为空时禁用文件加载。
func LoadWithDotEnv(path string, optional bool) (Config, error) {
	if path != "" {
		if err := LoadDotEnv(path, optional); err != nil {
			return Config{}, err
		}
	}
	return Load()
}
