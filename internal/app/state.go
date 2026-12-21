package app

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"
	"sync"
)

// reqState 是单次请求的可变状态；不同请求之间不共享会话或用户缓存。
type reqState struct {
	app           *App
	w             http.ResponseWriter
	r             *http.Request
	ctx           context.Context
	opts          map[string]string
	sess          *Session
	user          *User
	loaded        bool
	failed        bool
	cache         map[string]any
	locale        *localeState
	localeCode    string
	adminLocale   *localeState
	currentLocale *localeState
	activeTheme   string
	adminTheme    string
	adminAction   string
	clientRender  bool
	renderPostID  uint64
	hookMu        sync.Mutex
	hookOutputs   map[string]*strings.Builder
}

func (s *reqState) flashSet(kind, text string) {
	s.sess.Flash = append(s.sess.Flash, Flash{Type: kind, Text: text})
}

func (s *reqState) flashPull() []Flash {
	out := append([]Flash(nil), s.sess.Flash...)
	s.sess.Flash = nil
	return out
}

func randomToken(bytesLen int) (string, error) {
	buf := make([]byte, bytesLen)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func (s *reqState) csrfToken() string {
	if s.sess.CSRF == "" {
		token, err := randomToken(32)
		if err != nil {
			s.app.logError("csrf token generation failed", err)
			return ""
		}
		s.sess.CSRF = token
	}
	return s.sess.CSRF
}

func (s *reqState) csrfValid() bool {
	if s.sess == nil || s.sess.CSRF == "" {
		return false
	}
	token := s.postPassword("_csrf", 128)
	if token == "" {
		// AJAX 请求（如后台编辑器）只带请求头；仅当表单字段缺失时才回退，且沿用同样的长度上限与常量时间比较。
		token = s.r.Header.Get("X-CSRF-Token")
		if token == "" || len(token) > 128 || strings.IndexByte(token, 0) >= 0 {
			return false
		}
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(s.sess.CSRF)) == 1
}

func (s *reqState) extra(key, fallback string) string {
	if s.sess.Extra == nil {
		return fallback
	}
	if v, ok := s.sess.Extra[key]; ok {
		return v
	}
	return fallback
}

func (s *reqState) setExtra(key, value string) {
	if s.sess.Extra == nil {
		s.sess.Extra = map[string]string{}
	}
	if value == "" {
		delete(s.sess.Extra, key)
		return
	}
	s.sess.Extra[key] = value
}

func (s *reqState) securityHeaders() {
	h := s.w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
}

// requestPath 返回当前前台路径，保留伪静态 /page/1 与兼容 ?r= 两种入口。
func (s *reqState) requestPath() string {
	if raw, ok := s.queryFirst("r"); ok && raw != "" {
		return s.inputText("r", "", 2048, fromGet)
	}
	path := s.r.URL.Path
	if path == "" || path == "/index.php" {
		return "/"
	}
	if strings.HasPrefix(path, "/index.php/") {
		path = strings.TrimPrefix(path, "/index.php")
	}
	return path
}
