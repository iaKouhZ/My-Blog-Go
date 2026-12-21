package app

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func adminReturnTestState(t *testing.T, form url.Values) *reqState {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/admin/post/delete", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := req.ParseForm(); err != nil {
		t.Fatal(err)
	}
	return &reqState{r: req}
}

func TestAdminReturnURLValidation(t *testing.T) {
	a := &App{}
	fallback := "post/list&status=trash"
	fallbackURL := a.adminURL(fallback)

	allowed := []struct{ raw, want string }{
		{"post/list", "/admin/post/list"},
		{"post/list?status=all&type=post&page=2", "/admin/post/list?status=all&type=post&page=2"},
		{"comment/list?status=pending&author=%E4%B8%AD%E6%96%87&post_id=7&from=2026-01-01&to=2026-01-31&page=2", "/admin/comment/list?status=pending&author=%E4%B8%AD%E6%96%87&post_id=7&from=2026-01-01&to=2026-01-31&page=2"},
		{"user/list?page=3", "/admin/user/list?page=3"},
		{"category/list", "/admin/category/list"},
		{"theme/list", "/admin/theme/list"},
		{"plugin/list", "/admin/plugin/list"},
		{"log/list", "/admin/log/list"},
		{"setting/nav", "/admin/setting/nav"},
		{"setting/site", "/admin/setting/site"},
		{"setting/security", "/admin/setting/security"},
		{"post/list?", "/admin/post/list"},
	}
	for _, tc := range allowed {
		s := adminReturnTestState(t, url.Values{"return": {tc.raw}})
		if got := a.adminReturnURL(s, fallback); got != tc.want {
			t.Errorf("return %q => %q want %q", tc.raw, got, tc.want)
		}
	}

	rejected := []string{
		"",
		"https://evil.example/admin/post/list",
		"//evil.example/admin/post/list",
		"/admin/post/list",
		"\\admin\\post\\list",
		"post\\list",
		"post/list\r\nX-Injected: 1",
		"post/list\n",
		"post/list?status=all\n",
		"javascript:alert(1)",
		"post/edit",
		"user/edit?id=1",
		"profile/index",
		"post/list/../user/list",
		"post/list?x=<script>",
		"post/list?x=1&next=https://evil.example",
		"post/list?x=//evil.example",
		"post/list?x=\" onmouseover=\"alert(1)",
		"post/list?x=`test`",
		"post/list?x=hello world",
		"POST/LIST",
		"post/list?x=1#frag",
		"post/list?x=" + strings.Repeat("a", 520),
	}
	for _, raw := range rejected {
		s := adminReturnTestState(t, url.Values{"return": {raw}})
		if got := a.adminReturnURL(s, fallback); got != fallbackURL {
			t.Errorf("unsafe return %q => %q want fallback %q", raw, got, fallbackURL)
		}
	}

	// 缺少 return 字段时保持旧默认重定向。
	s := adminReturnTestState(t, url.Values{"id": {"1"}})
	if got := a.adminReturnURL(s, fallback); got != fallbackURL {
		t.Errorf("missing return => %q want fallback %q", got, fallbackURL)
	}
	// 未知后台页即使语法合法也必须回退。
	s = adminReturnTestState(t, url.Values{"return": {"upload/image?x=1"}})
	if got := a.adminReturnURL(s, fallback); got != fallbackURL {
		t.Errorf("unknown page => %q want fallback %q", got, fallbackURL)
	}
}

var adminInlinePostFormPattern = regexp.MustCompile(`(?s)<form\b([^>]*)>(.*?)</form>`)
var adminFormActionPattern = regexp.MustCompile(`action="\{\{adminURL "([^"]+)"\}\}"`)

func TestAdminListTemplatesPreserveReturnOnInlineActions(t *testing.T) {
	cases := []struct {
		file       string
		returnExpr string
		actions    map[string]int
	}{
		{
			file:       "post_list.html",
			returnExpr: `post/list?status={{$.status}}&amp;type={{$.type}}&amp;page={{$.page}}`,
			actions:    map[string]int{"post/top": 2, "post/audit": 2, "post/restore": 1, "post/destroy": 1, "post/delete": 1},
		},
		{
			file:       "comment_list.html",
			returnExpr: `comment/list?status={{$.status}}&amp;author={{urlquery $.fAuthor}}&amp;post_id={{$.fPostId}}&amp;from={{$.fFrom}}&amp;to={{$.fTo}}&amp;page={{$.page}}`,
			actions:    map[string]int{"comment/audit": 2, "comment/restore": 1, "comment/delete": 1},
		},
		{
			file:       "user_list.html",
			returnExpr: `user/list?page={{$.page}}`,
			actions:    map[string]int{"user/unlock": 1, "user/unban": 1, "user/ban": 1, "user/restore": 1, "user/deregister": 1},
		},
	}
	for _, tc := range cases {
		raw, err := os.ReadFile(filepath.Join("..", "..", "web", "themes", "admin-default", "templates", "pages", tc.file))
		if err != nil {
			t.Fatalf("read %s: %v", tc.file, err)
		}
		content := string(raw)
		if strings.Contains(strings.ToLower(content), "<script") {
			t.Errorf("%s must not contain inline script tags", tc.file)
		}
		seen := map[string]int{}
		for _, m := range adminInlinePostFormPattern.FindAllStringSubmatch(content, -1) {
			attrs, body := m[1], m[2]
			if !strings.Contains(attrs, `method="post"`) {
				continue
			}
			actionMatch := adminFormActionPattern.FindStringSubmatch(attrs)
			if actionMatch == nil {
				t.Errorf("%s: POST form lacks adminURL action: %s", tc.file, attrs)
				continue
			}
			action := actionMatch[1]
			seen[action]++
			wantHidden := `<input type="hidden" name="return" value="` + tc.returnExpr + `">`
			if !strings.Contains(body, wantHidden) {
				t.Errorf("%s form %s missing hidden return %s", tc.file, action, wantHidden)
			}
		}
		for action, wantCount := range tc.actions {
			if seen[action] != wantCount {
				t.Errorf("%s: action %s forms=%d want %d", tc.file, action, seen[action], wantCount)
			}
		}
		total := 0
		for _, n := range tc.actions {
			total += n
		}
		got := 0
		for _, n := range seen {
			got += n
		}
		if got != total {
			t.Errorf("%s: POST forms=%d want %d", tc.file, got, total)
		}
	}
}

// 依赖真实 MySQL；未设置 MYBLOG_TEST_DSN 时整例跳过。
func TestIntegrationAdminReturnRedirectPreservesFilters(t *testing.T) {
	env := newIntegrationEnv(t)
	a := env.app

	getLoc := func(s *reqState) string {
		rec, ok := s.w.(*httptest.ResponseRecorder)
		if !ok {
			t.Fatal("unexpected response writer type")
		}
		if rec.Code != http.StatusFound {
			t.Fatalf("status=%d want 302", rec.Code)
		}
		return rec.Header().Get("Location")
	}

	// 文章删除：携带 return 时回到原筛选/分页；非法 return 回退旧目标。
	s, _ := newReauthTestState(t, env, "post/delete", url.Values{"id": {"0"}, "return": {"post/list?status=all&type=post&page=2"}})
	a.adminPostDelete(s)
	if loc, want := getLoc(s), a.adminURL("post/list?status=all&type=post&page=2"); loc != want {
		t.Fatalf("post delete return location=%q want %q", loc, want)
	}
	s, _ = newReauthTestState(t, env, "post/delete", url.Values{"id": {"0"}, "return": {"https://evil.example/"}})
	a.adminPostDelete(s)
	if loc, want := getLoc(s), a.adminURL("post/list&status=trash"); loc != want {
		t.Fatalf("post delete unsafe return location=%q want %q", loc, want)
	}

	// 置顶：有 return 用 return，无 return 保留 status/type 旧目标。
	s, _ = newReauthTestState(t, env, "post/top", url.Values{"id": {"0"}, "status": {"draft"}, "type": {"post"}, "return": {"post/list?status=draft&type=post&page=2"}})
	a.adminPostTop(s)
	if loc, want := getLoc(s), a.adminURL("post/list?status=draft&type=post&page=2"); loc != want {
		t.Fatalf("post top return location=%q want %q", loc, want)
	}
	s, _ = newReauthTestState(t, env, "post/top", url.Values{"id": {"0"}, "status": {"draft"}, "type": {"post"}})
	a.adminPostTop(s)
	if loc, want := getLoc(s), a.adminURL("post/list&status=draft&type=post"); loc != want {
		t.Fatalf("post top fallback location=%q want %q", loc, want)
	}

	// 评论审核/删除/恢复：保留完整筛选参数。
	commentReturn := "comment/list?status=all&author=%E4%B8%AD&post_id=0&from=2026-01-01&to=2026-01-31&page=1"
	s, _ = newReauthTestState(t, env, "comment/audit", url.Values{"id": {"0"}, "decision": {"approve"}, "return": {commentReturn}})
	a.adminCommentAudit(s)
	if loc, want := getLoc(s), a.adminURL(commentReturn); loc != want {
		t.Fatalf("comment audit return location=%q want %q", loc, want)
	}
	s, _ = newReauthTestState(t, env, "comment/delete", url.Values{"id": {"0"}, "return": {commentReturn}})
	a.adminCommentDelete(s)
	if loc, want := getLoc(s), a.adminURL(commentReturn); loc != want {
		t.Fatalf("comment delete return location=%q want %q", loc, want)
	}
	s, _ = newReauthTestState(t, env, "comment/restore", url.Values{"id": {"0"}})
	a.adminCommentRestore(s)
	if loc, want := getLoc(s), a.adminURL("comment/list&status=trash"); loc != want {
		t.Fatalf("comment restore fallback location=%q want %q", loc, want)
	}

	// 用户列表：解锁/解封/恢复携带分页；封禁/注销重验失败也保留 return。
	userReturn := "user/list?page=3"
	s, _ = newReauthTestState(t, env, "user/unlock", url.Values{"id": {"0"}, "return": {userReturn}})
	a.adminUserUnlock(s)
	if loc, want := getLoc(s), a.adminURL(userReturn); loc != want {
		t.Fatalf("user unlock return location=%q want %q", loc, want)
	}
	s, _ = newReauthTestState(t, env, "user/unban", url.Values{"id": {"0"}, "return": {userReturn}})
	a.adminUserUnban(s)
	if loc, want := getLoc(s), a.adminURL(userReturn); loc != want {
		t.Fatalf("user unban return location=%q want %q", loc, want)
	}
	s, _ = newReauthTestState(t, env, "user/restore", url.Values{"id": {"0"}, "return": {userReturn}})
	a.adminUserRestore(s)
	if loc, want := getLoc(s), a.adminURL(userReturn); loc != want {
		t.Fatalf("user restore return location=%q want %q", loc, want)
	}
	s, _ = newReauthTestState(t, env, "user/ban", url.Values{"id": {"0"}, "return": {userReturn}})
	a.adminUserBan(s)
	if loc, want := getLoc(s), a.adminURL(userReturn); loc != want {
		t.Fatalf("user ban reauth failure location=%q want %q", loc, want)
	}
	if len(s.sess.Flash) == 0 || s.sess.Flash[len(s.sess.Flash)-1].Type != "error" {
		t.Fatalf("user ban missing error flash: %#v", s.sess.Flash)
	}
	s, _ = newReauthTestState(t, env, "user/deregister", url.Values{"id": {"0"}, "return": {userReturn}})
	a.adminUserDeregister(s)
	if loc, want := getLoc(s), a.adminURL(userReturn); loc != want {
		t.Fatalf("user deregister reauth failure location=%q want %q", loc, want)
	}
	s, _ = newReauthTestState(t, env, "user/unban", url.Values{"id": {"0"}})
	a.adminUserUnban(s)
	if loc, want := getLoc(s), a.adminURL("user/list"); loc != want {
		t.Fatalf("user unban fallback location=%q want %q", loc, want)
	}
}
