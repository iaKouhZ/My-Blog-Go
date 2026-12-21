// Package aliyun 提供阿里云 RPC 风格 API 的最小签名客户端。
//
// 仅依赖标准库实现 HMAC-SHA1 签名（与 PHP AliyunRpc 一致的开放 API RPC 规范），
// AccessKeySecret 与请求签名不进入错误文本或日志。
package aliyun

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- 阿里云 RPC 协议固定要求 HMAC-SHA1，仅用于请求签名
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	// DefaultEndpoint 是短信服务 dysmsapi 的默认公网端点。
	DefaultEndpoint = "https://dysmsapi.aliyuncs.com/"
	// APIVersion 是短信 API 的版本号，与 PHP 实现保持一致。
	APIVersion = "2017-05-25"

	defaultRegionID       = "cn-hangzhou"
	defaultRequestTimeout = 15 * time.Second
	maxResponseBytes      = 1 << 20
	maxErrorCodeRunes     = 64
	maxErrorMessageRunes  = 160
	maxRequestIDRunes     = 64
	redactedMarker        = "[已隐藏]"
	timestampLayout       = "2006-01-02T15:04:05Z"
)

// Client 是阿里云 RPC 客户端。零值字段按安全默认值处理：Endpoint 为空时使用
// DefaultEndpoint，HTTPClient 为空时使用带超时的标准客户端；重定向一律不跟随，
// 避免已签名请求被转发到其它主机。Client 可在配置完成后并发调用。
type Client struct {
	AccessKeyID     string
	AccessKeySecret string
	Endpoint        string
	HTTPClient      *http.Client

	// 仅用于包内测试注入确定性的时间与随机数，生产路径使用系统时钟与 crypto/rand。
	now   func() time.Time
	nonce func() (string, error)
}

// String 返回脱敏摘要，避免调用方误用 fmt 打印客户端时泄露 AccessKeySecret。
func (c *Client) String() string {
	if c == nil {
		return "aliyun.Client(nil)"
	}
	endpoint := c.Endpoint
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	return fmt.Sprintf("aliyun.Client{endpoint=%q requestTimeout=%s}", endpoint, defaultRequestTimeout)
}

// GoString 覆盖 %#v 格式化，返回与 String 相同的脱敏摘要。
func (c *Client) GoString() string {
	return c.String()
}

// APIError 表示阿里云网关返回的非 2xx 响应，字段均已去除控制字符、截断并脱敏。
type APIError struct {
	HTTPStatus int
	Code       string
	Message    string
	RequestID  string
}

// Error 实现 error 接口。
func (e *APIError) Error() string {
	if e == nil {
		return "阿里云 API 错误"
	}
	text := fmt.Sprintf("阿里云 API 错误（HTTP %d）", e.HTTPStatus)
	if e.Code != "" {
		text += "：" + e.Code
	}
	if e.Message != "" {
		text += "：" + e.Message
	}
	return text
}

// Call 调用一个 RPC 动作。params 为业务参数，值为空字符串的项会被剔除，
// RegionId 可在 params 中覆盖默认的 cn-hangzhou，其余公共参数不允许被业务参数覆盖。
// HTTP 非 2xx 时返回 *APIError；HTTP 2xx 且 JSON 解析成功时返回解码后的对象，
// 业务层仍需按响应中的 Code 判断动作是否成功。ctx 取消会中止请求。
func (c *Client) Call(ctx context.Context, action string, params map[string]string) (map[string]any, error) {
	if c == nil {
		return nil, errors.New("阿里云客户端未初始化")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("阿里云请求已取消：%w", err)
	}
	if c.AccessKeyID == "" || c.AccessKeySecret == "" {
		return nil, errors.New("阿里云 AccessKeyId 或 AccessKeySecret 未配置")
	}
	if err := validateAction(action); err != nil {
		return nil, err
	}
	endpoint, err := resolveEndpoint(c.Endpoint)
	if err != nil {
		return nil, err
	}
	for key := range params {
		if err := validateParamKey(key); err != nil {
			return nil, err
		}
	}

	now := time.Now
	if c.now != nil {
		now = c.now
	}
	nonceFn := c.nonce
	if nonceFn == nil {
		nonceFn = randomNonce
	}
	nonce, err := nonceFn()
	if err != nil {
		return nil, fmt.Errorf("阿里云签名随机数生成失败：%w", err)
	}
	if nonce == "" {
		return nil, errors.New("阿里云签名随机数生成失败")
	}

	allParams := map[string]string{
		"AccessKeyId":      c.AccessKeyID,
		"Action":           action,
		"Format":           "JSON",
		"RegionId":         defaultRegionID,
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureNonce":   nonce,
		"SignatureVersion": "1.0",
		"Timestamp":        now().UTC().Format(timestampLayout),
		"Version":          APIVersion,
	}
	for key, value := range params {
		if value == "" {
			continue
		}
		if isReservedParam(key) {
			if key == "RegionId" {
				allParams[key] = value
				continue
			}
			return nil, fmt.Errorf("阿里云参数 %q 为保留参数，不能由业务参数覆盖", key)
		}
		allParams[key] = value
	}

	signature := signRPC("POST", allParams, c.AccessKeySecret)
	allParams["Signature"] = signature

	form := make(url.Values, len(allParams))
	for key, value := range allParams {
		form.Set(key, value)
	}
	body := form.Encode()
	secrets := scrubValues(c.AccessKeySecret, signature)

	reqCtx, cancel := context.WithTimeout(ctx, defaultRequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint.String(), strings.NewReader(body))
	if err != nil {
		return nil, errors.New("构造阿里云请求失败")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		// net/http 的错误只含方法与 URL，不包含表单正文、密钥或签名。
		return nil, fmt.Errorf("阿里云请求失败：%w", err)
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxResponseBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("读取阿里云响应失败：%w", err)
	}
	if len(raw) > maxResponseBytes {
		return nil, errors.New("阿里云响应超过大小上限")
	}

	var object map[string]any
	decodeErr := json.Unmarshal(raw, &object)
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		apiErr := &APIError{HTTPStatus: resp.StatusCode}
		if decodeErr == nil && object != nil {
			apiErr.Code = sanitizeText(stringMember(object, "Code"), maxErrorCodeRunes, secrets)
			apiErr.Message = sanitizeText(stringMember(object, "Message"), maxErrorMessageRunes, secrets)
			apiErr.RequestID = sanitizeText(stringMember(object, "RequestId"), maxRequestIDRunes, secrets)
		}
		return nil, apiErr
	}
	if decodeErr != nil || object == nil {
		return nil, fmt.Errorf("阿里云响应 JSON 解析失败（HTTP %d）", resp.StatusCode)
	}
	return object, nil
}

func (c *Client) httpClient() *http.Client {
	noRedirect := func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if c.HTTPClient != nil {
		client := *c.HTTPClient
		client.CheckRedirect = noRedirect
		return &client
	}
	return &http.Client{Timeout: defaultRequestTimeout, CheckRedirect: noRedirect}
}

func resolveEndpoint(raw string) (*url.URL, error) {
	if raw == "" {
		raw = DefaultEndpoint
	}
	parsed, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" {
		return nil, errors.New("阿里云 Endpoint 必须为不含凭据与查询串的 https 绝对地址")
	}
	if parsed.Hostname() == "" {
		return nil, errors.New("阿里云 Endpoint 缺少主机名")
	}
	parsed.Scheme = "https"
	return parsed, nil
}

func validateAction(action string) error {
	if action == "" {
		return errors.New("阿里云 Action 不能为空")
	}
	for i := 0; i < len(action); i++ {
		if action[i] <= 0x20 || action[i] >= 0x7f {
			return errors.New("阿里云 Action 包含非法字符")
		}
	}
	return nil
}

func validateParamKey(key string) error {
	if key == "" {
		return errors.New("阿里云业务参数名不能为空")
	}
	for _, r := range key {
		if unicode.IsControl(r) || r == '&' || r == '=' {
			return errors.New("阿里云业务参数名包含非法字符")
		}
	}
	return nil
}

func isReservedParam(key string) bool {
	switch key {
	case "AccessKeyId", "Action", "Format", "RegionId", "Signature", "SignatureMethod",
		"SignatureNonce", "SignatureVersion", "Timestamp", "Version":
		return true
	default:
		return false
	}
}

func randomNonce() (string, error) {
	buf := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func stringMember(object map[string]any, key string) string {
	if value, ok := object[key].(string); ok {
		return value
	}
	return ""
}

// canonicalQuery 按参数名排序后逐项做 RFC3986 编码并以 & 拼接。
func canonicalQuery(params map[string]string) string {
	keys := make([]string, 0, len(params))
	for key := range params {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, key := range keys {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(percentEncode(key))
		b.WriteByte('=')
		b.WriteString(percentEncode(params[key]))
	}
	return b.String()
}

func stringToSign(method string, params map[string]string) string {
	return strings.ToUpper(method) + "&" + percentEncode("/") + "&" + percentEncode(canonicalQuery(params))
}

func signRPC(method string, params map[string]string, accessKeySecret string) string {
	mac := hmac.New(sha1.New, []byte(accessKeySecret+"&"))
	_, _ = mac.Write([]byte(stringToSign(method, params)))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// percentEncode 遵循阿里云 POP 编码规则：仅 A-Z a-z 0-9 - _ . ~ 原样保留，
// 空格编码为 %20，'*' 编码为 %2A，'+' 编码为 %2B，其余字节用大写十六进制。
func percentEncode(value string) string {
	const upperHex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upperHex[c>>4])
		b.WriteByte(upperHex[c&0x0f])
	}
	return b.String()
}

// scrubValues 收集响应中可能回显的敏感串（原始、编码、解码形式），按长度降序替换，
// 避免短串先替换后破坏长串匹配。
func scrubValues(accessKeySecret, signature string) []string {
	seen := make(map[string]struct{})
	values := make([]string, 0, 8)
	add := func(value string) {
		if value == "" {
			return
		}
		if _, ok := seen[value]; ok {
			return
		}
		seen[value] = struct{}{}
		values = append(values, value)
	}
	for _, raw := range []string{accessKeySecret, signature} {
		add(raw)
		add(percentEncode(raw))
		add(url.QueryEscape(raw))
		if decoded, err := url.QueryUnescape(raw); err == nil {
			add(decoded)
		}
	}
	sort.Slice(values, func(i, j int) bool {
		if len(values[i]) != len(values[j]) {
			return len(values[i]) > len(values[j])
		}
		return values[i] < values[j]
	})
	return values
}

func sanitizeText(text string, maxRunes int, secrets []string) string {
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		text = strings.ReplaceAll(text, secret, redactedMarker)
	}
	text = strings.Map(func(r rune) rune {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			return ' '
		case unicode.IsControl(r) || r == '\u2028' || r == '\u2029':
			return -1
		default:
			return r
		}
	}, text)
	text = strings.TrimSpace(text)
	runes := []rune(text)
	if len(runes) > maxRunes {
		text = string(runes[:maxRunes]) + "…"
	}
	return text
}
