package app

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"myblog/internal/config"
)

func TestInstallTokenMatches(t *testing.T) {
	const token = "a1b2c3d4e5f6g7h8i9j0k1l2"
	cases := []struct {
		name       string
		configured string
		provided   string
		want       bool
	}{
		{"exact match", token, token, true},
		{"empty configured", "", "", false},
		{"empty configured with token", "", token, false},
		{"empty provided", token, "", false},
		{"missing suffix", token, token[:len(token)-1], false},
		{"extra suffix", token, token + "x", false},
		{"same length mismatch", token, "b1b2c3d4e5f6g7h8i9j0k1l2", false},
		{"leading space mismatch", token, " " + token, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := installTokenMatches(tc.configured, tc.provided); got != tc.want {
				t.Fatalf("installTokenMatches()=%v want %v", got, tc.want)
			}
		})
	}
}

// 未配置 MYBLOG_INSTALL_TOKEN 时 /install 的 GET/POST 一律 404，且不得触碰数据库或渲染表单。
func TestInstallGateUnconfiguredReturns404(t *testing.T) {
	a := &App{cfg: config.Config{InstallLock: filepath.Join(t.TempDir(), "installed.lock")}}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			req := httptest.NewRequest(method, "/install", strings.NewReader("install_token=whatever"))
			rec := httptest.NewRecorder()
			s := &reqState{app: a, w: rec, r: req, ctx: req.Context(), opts: map[string]string{}}
			a.handleInstall(s)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("%s /install without token status=%d want 404", method, rec.Code)
			}
			if strings.Contains(rec.Body.String(), "首次初始化") {
				t.Fatalf("%s /install without token rendered the install form", method)
			}
		})
	}
}

// 已安装站点即使配置了令牌也必须返回 404，且不查询数据库。
func TestInstallGateInstalledReturns404(t *testing.T) {
	lock := filepath.Join(t.TempDir(), "installed.lock")
	if err := os.WriteFile(lock, []byte("installed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: config.Config{InstallToken: "0123456789abcdef", InstallLock: lock}}
	req := httptest.NewRequest(http.MethodGet, "/install", nil)
	rec := httptest.NewRecorder()
	a.handleInstall(&reqState{app: a, w: rec, r: req, ctx: req.Context(), opts: map[string]string{}})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("installed /install status=%d want 404", rec.Code)
	}
}

// 令牌字段按口令语义读取：不 trim、超长与 NUL 整体拒绝，避免配置令牌与提交值出现隐式归一化差异。
func TestInstallTokenFieldExtraction(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  string
	}{
		{"exact", "  padded-token-0123456789  ", "  padded-token-0123456789  "},
		{"NUL rejected", "token-0123456789\x00", ""},
		{"overlong rejected", strings.Repeat("a", 129), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/install", strings.NewReader("install_token="+tc.value))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if err := req.ParseForm(); err != nil {
				t.Fatal(err)
			}
			s := &reqState{r: req}
			if got := s.postPassword("install_token", 128); got != tc.want {
				t.Fatalf("postPassword(install_token)=%q want %q", got, tc.want)
			}
		})
	}
}
