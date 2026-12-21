package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"

	"myblog/internal/store"
)

// Session 是服务端会话内容；Cookie 只携带不可预测的 256 位随机 ID。
type Session struct {
	ID                string            `json:"id"`
	UID               uint64            `json:"uid,omitempty"`
	Role              string            `json:"role,omitempty"`
	PwdFP             string            `json:"pwd_fp,omitempty"`
	LastActive        int64             `json:"last_active,omitempty"`
	PwdExpired        bool              `json:"pwd_expired,omitempty"`
	CSRF              string            `json:"csrf,omitempty"`
	Flash             []Flash           `json:"flash,omitempty"`
	ImgApprovalSecret string            `json:"img_approval_secret,omitempty"`
	Extra             map[string]string `json:"extra,omitempty"`
}

// SessionStore 抽象 mysql / memory 两种会话存储；两版 PHP/Go 会话不互通。
type SessionStore interface {
	Load(ctx context.Context, id string) (*Session, error)
	Save(ctx context.Context, sess *Session, expires time.Time) error
	Delete(ctx context.Context, id string) error
}

func newSessionID() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func validSessionID(id string) bool {
	if len(id) != 64 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func newBlankSession() (*Session, error) {
	id, err := newSessionID()
	if err != nil {
		return nil, err
	}
	return &Session{ID: id}, nil
}

// mysqlSessionStore 复用 plugin_data 的保留命名空间，不新增数据库表。
type mysqlSessionStore struct {
	db  *store.DB
	now func() time.Time
}

// 说明：mysqlSessionStore 的方法在 session_mysql.go 中实现，避免把 SQL 混入 Cookie 处理。

type memorySessionEntry struct {
	sess    *Session
	expires time.Time
}

// memorySessionStore 仅用于开发与测试；生产默认使用 MySQL 共享会话。
type memorySessionStore struct {
	mu   sync.Mutex
	data map[string]memorySessionEntry
}

func newMemorySessionStore() *memorySessionStore {
	return &memorySessionStore{data: map[string]memorySessionEntry{}}
}

func cloneSession(s *Session) *Session {
	if s == nil {
		return nil
	}
	copied := *s
	copied.Flash = append([]Flash(nil), s.Flash...)
	if s.Extra != nil {
		copied.Extra = make(map[string]string, len(s.Extra))
		for k, v := range s.Extra {
			copied.Extra[k] = v
		}
	}
	return &copied
}

func (m *memorySessionStore) Load(_ context.Context, id string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.data[id]
	if !ok {
		return nil, nil
	}
	if !entry.expires.After(time.Now()) {
		delete(m.data, id)
		return nil, nil
	}
	return cloneSession(entry.sess), nil
}

func (m *memorySessionStore) Save(_ context.Context, sess *Session, expires time.Time) error {
	if sess == nil || !validSessionID(sess.ID) {
		return errors.New("invalid session")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[sess.ID] = memorySessionEntry{sess: cloneSession(sess), expires: expires}
	return nil
}

func (m *memorySessionStore) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, id)
	return nil
}

func isHTTPS(r *http.Request, opts map[string]string) bool {
	if r.TLS != nil {
		return true
	}
	// 只有直连对端命中管理员配置的可信代理 CIDR 时才信任转发头；默认仅回环，
	// 内网直连客户端与公网客户端都不能伪造 X-Forwarded-Proto。
	raw, ok := opts["trusted_proxy_cidrs"]
	if !ok {
		raw = defaultTrustedProxyCIDRs
	}
	ip := net.ParseIP(remoteIP(r))
	if ip == nil || !trustedProxyContains(raw, ip) {
		return false
	}
	proto := r.Header.Get("X-Forwarded-Proto")
	if i := indexByte(proto, ','); i >= 0 {
		proto = proto[:i]
	}
	return equalFoldTrim(proto, "https")
}

// defaultTrustedProxyCIDRs 是未配置时的安全默认：仅本机回环反代。
const defaultTrustedProxyCIDRs = "127.0.0.1/32,::1/128"

// normalizeProxyCIDR 将单个 IP 或 CIDR 规范化为网络字符串；非法输入返回 false。
func normalizeProxyCIDR(token string) (string, bool) {
	if strings.Contains(token, "/") {
		_, network, err := net.ParseCIDR(token)
		if err != nil {
			return "", false
		}
		return network.String(), true
	}
	ip := net.ParseIP(token)
	if ip == nil {
		return "", false
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String() + "/32", true
	}
	return ip.String() + "/128", true
}

// parseTrustedProxyCIDRs 按逗号/空白/换行拆分并逐项校验，返回规范化且去重的列表；
// 任意一项非法即整体拒绝（valid=false），空输入是合法的空列表。
func parseTrustedProxyCIDRs(raw string) ([]string, bool) {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || unicode.IsSpace(r)
	})
	out := make([]string, 0, len(fields))
	seen := make(map[string]bool, len(fields))
	for _, field := range fields {
		cidr, ok := normalizeProxyCIDR(field)
		if !ok {
			return nil, false
		}
		if !seen[cidr] {
			seen[cidr] = true
			out = append(out, cidr)
		}
	}
	return out, true
}

// trustedProxyContains 判断地址是否命中已配置的可信代理列表；存储值损坏时按 fail-close 处理。
func trustedProxyContains(raw string, ip net.IP) bool {
	cidrs, ok := parseTrustedProxyCIDRs(raw)
	if !ok {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, cidr := range cidrs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

func equalFoldTrim(s, target string) bool {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t') {
		s = s[:len(s)-1]
	}
	if len(s) != len(target) {
		return false
	}
	for i := 0; i < len(s); i++ {
		a, b := s[i], target[i]
		if a >= 'A' && a <= 'Z' {
			a += 'a' - 'A'
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return true
}

func sessionCookieFor(r *http.Request, opts map[string]string, id string) *http.Cookie {
	return &http.Cookie{ // #nosec G124 -- Secure 依 isHTTPS 判定，HttpOnly 与 SameSite=Lax 已显式设置
		Name:     sessionCookie,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS(r, opts),
		SameSite: http.SameSiteLaxMode,
	}
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request, opts map[string]string) {
	c := sessionCookieFor(r, opts, "") // #nosec G124 -- 复用会话 Cookie 的 Secure/HttpOnly/SameSite 配置
	c.MaxAge = -1
	c.Expires = time.Unix(1, 0)
	http.SetCookie(w, c)
}
