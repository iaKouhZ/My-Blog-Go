package app

import (
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

type inputScope int

const (
	fromAny inputScope = iota
	fromGet
	fromPost
)

var (
	emailPattern = regexp.MustCompile(`^[A-Za-z0-9.!#$%&'*+/=?^_` + "`" + `{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)
	phonePattern = regexp.MustCompile(`^1[3-9][0-9]{9}$`)
	slugPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,99}$`)
)

func (s *reqState) values(scope inputScope) (url.Values, url.Values) {
	if s.r == nil {
		return nil, nil
	}
	switch scope {
	case fromGet:
		return s.r.URL.Query(), nil
	case fromPost:
		return nil, s.r.PostForm
	default:
		return s.r.URL.Query(), s.r.PostForm
	}
}

func (s *reqState) rawInput(key string, scope inputScope) (string, bool) {
	get, post := s.values(scope)
	if scope == fromPost || scope == fromAny {
		if vals, ok := post[key]; ok && len(vals) > 0 {
			return vals[0], true
		}
	}
	if scope == fromGet || scope == fromAny {
		if vals, ok := get[key]; ok && len(vals) > 0 {
			return vals[0], true
		}
	}
	return "", false
}

func (s *reqState) queryFirst(key string) (string, bool) {
	if s.r == nil {
		return "", false
	}
	vals, ok := s.r.URL.Query()[key]
	if !ok || len(vals) == 0 {
		return "", false
	}
	return vals[0], true
}

// inputInt 复刻统一校验器：缺失或非整串整数时使用缺省值。
func (s *reqState) inputInt(key string, fallback int, scope inputScope) int {
	raw, ok := s.rawInput(key, scope)
	if !ok || raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return fallback
	}
	return n
}

// inputText 去首尾空白，按 Unicode 字符数截断；数组参数不视为字符串。
func (s *reqState) inputText(key, fallback string, maxRunes int, scope inputScope) string {
	raw, ok := s.rawInput(key, scope)
	if !ok {
		return fallback
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	return truncateRunes(raw, maxRunes)
}

// inputLongText 保留正文原始空白，超长按字符数截断；需要严格字节限制的调用方应使用 rawPost。
func (s *reqState) inputLongText(key, fallback string, maxRunes int) string {
	raw, ok := s.rawInput(key, fromPost)
	if !ok {
		return fallback
	}
	if maxRunes <= 0 || utf8.RuneCountInString(raw) <= maxRunes {
		return raw
	}
	return truncateRunes(raw, maxRunes)
}

func truncateRunes(v string, max int) string {
	if max <= 0 || utf8.RuneCountInString(v) <= max {
		return v
	}
	runes := []rune(v)
	return string(runes[:max])
}

func (s *reqState) inputEmail(key, fallback string, scope inputScope) string {
	raw, ok := s.rawInput(key, scope)
	raw = strings.TrimSpace(raw)
	if !ok || raw == "" {
		return fallback
	}
	if len(raw) > 128 || !emailPattern.MatchString(raw) {
		return ""
	}
	return raw
}

func (s *reqState) inputPhone(key, fallback string, scope inputScope) string {
	raw, _ := s.rawInput(key, scope)
	raw = strings.TrimSpace(raw)
	if !phonePattern.MatchString(raw) {
		return fallback
	}
	return raw
}

func (s *reqState) inputSlug(key, fallback string, scope inputScope) string {
	raw, _ := s.rawInput(key, scope)
	raw = strings.TrimSpace(raw)
	if !slugPattern.MatchString(raw) {
		return fallback
	}
	return raw
}

func (s *reqState) inputEnum(key string, allowed []string, fallback string, scope inputScope) string {
	raw, ok := s.rawInput(key, scope)
	if !ok {
		return fallback
	}
	for _, a := range allowed {
		if raw == a {
			return raw
		}
	}
	return fallback
}

// postPassword 读取口令/密钥原文：不 trim、不截断，超长或含 NUL 时整体拒绝。
func (s *reqState) postPassword(key string, maxBytes int) string {
	raw, ok := s.rawInput(key, fromPost)
	if !ok || raw == "" || len(raw) > maxBytes || strings.IndexByte(raw, 0) >= 0 {
		return ""
	}
	return raw
}

func (s *reqState) postRaw(key string, maxBytes int) (string, bool) {
	raw, ok := s.rawInput(key, fromPost)
	if !ok || len(raw) > maxBytes || strings.IndexByte(raw, 0) >= 0 {
		return "", false
	}
	return raw, true
}

func remoteIP(r *http.Request) string {
	remote := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	ip := net.ParseIP(strings.Trim(remote, "[]"))
	if ip == nil {
		return "0.0.0.0"
	}
	return ip.String()
}

// clientIP 是唯一允许读取客户端地址的函数；默认只信 RemoteAddr。
// 启用 ip_header_enabled 时仍要求直连对端命中 trusted_proxy_cidrs（与 isHTTPS 一致），
// 未受信直连客户端无法伪造转发标头影响限流与审计。
func clientIP(r *http.Request, opts map[string]string) string {
	remote := remoteIP(r)
	if opts["ip_header_enabled"] != "1" {
		return remote
	}
	trustedRaw, ok := opts["trusted_proxy_cidrs"]
	if !ok {
		trustedRaw = defaultTrustedProxyCIDRs
	}
	if peer := net.ParseIP(remote); peer == nil || !trustedProxyContains(trustedRaw, peer) {
		return remote
	}
	for _, name := range strings.Split(opts["ip_header_name"], ",") {
		name = strings.TrimSpace(name)
		if name == "" || !regexp.MustCompile(`^[A-Za-z0-9-]+$`).MatchString(name) {
			continue
		}
		raw := strings.TrimSpace(r.Header.Get(name))
		if raw == "" {
			continue
		}
		first := strings.TrimSpace(strings.Split(raw, ",")[0])
		if ip := net.ParseIP(first); ip != nil {
			return ip.String()
		}
	}
	return remote
}

func clientUA(r *http.Request) string {
	return truncateRunes(r.UserAgent(), 255)
}

func clientIPKey(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	if v4 := parsed.To4(); v4 != nil {
		return v4.String()
	}
	return parsed.Mask(net.CIDRMask(64, 128)).String()
}
