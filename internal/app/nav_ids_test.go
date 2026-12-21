package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// nav_page_ids 历史上存在数字数组与字符串数组两种写法，两种都必须能被识别，
// 否则侧边栏导航会消失，文章编辑页还会误报修订冲突。
func TestNavContainsParsesNumericAndStringNavIDs(t *testing.T) {
	for _, raw := range []string{`[1,2]`, `["1"]`} {
		s := &reqState{opts: map[string]string{"nav_page_ids": raw}}
		if !s.navContains(1) {
			t.Fatalf("navContains(1) = false for nav_page_ids %s", raw)
		}
		if s.navContains(3) {
			t.Fatalf("navContains(3) = true for nav_page_ids %s", raw)
		}
	}
}

// renderPage 在主题缺失/不可渲染时必须返回 500 而不是空的 200。
// 渲染失败路径会写审计日志，因此与仓库其他真实 MySQL 用例一样依赖
// MYBLOG_TEST_DSN；未设置时跳过。
func TestRenderPageWritesInternalServerError(t *testing.T) {
	env := newIntegrationEnv(t)
	// 指向空目录，使默认主题也无法加载，从而稳定触发渲染失败。
	env.app.cfg.ThemeDir = t.TempDir()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	s := &reqState{
		app:   env.app,
		w:     rec,
		r:     req,
		ctx:   context.Background(),
		opts:  map[string]string{},
		cache: map[string]any{},
		sess:  &Session{},
	}
	s.renderPage("index", nil)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("renderPage status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	body := rec.Body.String()
	if strings.Contains(body, env.app.cfg.ThemeDir) || strings.Contains(body, "templates") {
		t.Fatalf("error body leaks internal path: %q", body)
	}
}
