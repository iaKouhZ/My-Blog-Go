package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"myblog/internal/hook"
)

func commentTestState(opts map[string]string) *reqState {
	return &reqState{app: &App{}, ctx: context.Background(), opts: opts, cache: map[string]any{}}
}

func TestCommentClosedOptionDefault(t *testing.T) {
	found := false
	for _, d := range optionDefaults {
		if d.Key == "comments_closed" {
			found = true
			if d.Value != "0" {
				t.Fatalf("comments_closed default = %q, want 0", d.Value)
			}
		}
	}
	if !found {
		t.Fatal("optionDefaults missing comments_closed")
	}
	if commentTestState(map[string]string{}).commentsClosedGlobally() {
		t.Fatal("comments must stay open when option is absent")
	}
}

func TestCommentClosureHelpers(t *testing.T) {
	open := commentTestState(map[string]string{})
	if open.commentsClosedGlobally() || open.commentPostClosed(3) || open.commentClosedForPost(3) {
		t.Fatal("default state must be open")
	}

	global := commentTestState(map[string]string{"comments_closed": "1"})
	if !global.commentsClosedGlobally() || !global.commentClosedForPost(99) {
		t.Fatal("comments_closed=1 must close every post")
	}
	if global.commentPostClosed(99) {
		t.Fatal("global closure must not be reported as per-post closure")
	}

	perPost := commentTestState(map[string]string{"comment_closed_posts": `[3,8]`})
	if !perPost.commentPostClosed(3) || !perPost.commentClosedForPost(8) {
		t.Fatal("listed post IDs must be closed")
	}
	if perPost.commentClosedForPost(4) || perPost.commentPostClosed(4) || perPost.commentsClosedGlobally() {
		t.Fatal("unlisted post must remain open")
	}

	mixed := commentTestState(map[string]string{"comment_closed_posts": `["5",-1,0,"bad"]`})
	if !mixed.commentClosedForPost(5) {
		t.Fatal("numeric string IDs must be accepted by parseNavIDs")
	}
	if mixed.commentClosedForPost(0) || mixed.commentClosedForPost(1) {
		t.Fatal("invalid or non-positive IDs must be ignored")
	}

	for _, tc := range []struct {
		raw    string
		postID uint64
		closed bool
		want   string
	}{
		{"", 5, true, "[5]"},
		{"[]", 5, true, "[5]"},
		{"[5]", 5, true, "[5]"},
		{"[5,5]", 5, true, "[5]"},
		{"[5,7]", 5, false, "[7]"},
		{"[5,7]", 9, false, "[5,7]"},
		{"[5,7]", 5, true, "[7,5]"},
		{"", 0, true, "[]"},
		{"not-json", 3, true, "[3]"},
	} {
		ids := commentClosedListWith(tc.raw, tc.postID, tc.closed)
		encoded, err := json.Marshal(ids)
		if err != nil {
			t.Fatal(err)
		}
		if string(encoded) != tc.want {
			t.Errorf("commentClosedListWith(%q,%d,%v)=%s want %s", tc.raw, tc.postID, tc.closed, encoded, tc.want)
		}
	}
}

func TestCommentAreaStateCoreClosureAfterPluginFilter(t *testing.T) {
	post := &Post{ID: 3}
	perPost := commentTestState(map[string]string{"comment_closed_posts": `[3]`})
	if state := perPost.commentAreaState(post); !state.List || state.Form || state.Actions {
		t.Fatalf("per-post closed area state = %+v, want list only", state)
	}
	global := commentTestState(map[string]string{"comments_closed": "1"})
	if state := global.commentAreaState(&Post{ID: 7}); !state.List || state.Form || state.Actions {
		t.Fatalf("global closed area state = %+v, want list only", state)
	}
	open := commentTestState(map[string]string{"comment_closed_posts": `[8]`})
	if state := open.commentAreaState(post); !state.List || !state.Form || !state.Actions {
		t.Fatalf("open area state = %+v, want list/form/actions", state)
	}
	if state := perPost.commentAreaState(nil); !state.List || !state.Form || !state.Actions {
		t.Fatalf("nil post area state = %+v, want defaults", state)
	}

	allowAllBus := hook.NewBus()
	if err := allowAllBus.OnOwned("test-plugin", "comment_area_state", 10, hook.FailOpen, func(ctx context.Context, args ...any) (any, error) {
		return map[string]any{"list": true, "form": true, "actions": true}, nil
	}); err != nil {
		t.Fatal(err)
	}
	closedWithPlugin := &reqState{
		app: &App{bus: allowAllBus}, ctx: context.Background(),
		opts: map[string]string{"comment_closed_posts": `[3]`}, cache: map[string]any{},
	}
	if state := closedWithPlugin.commentAreaState(post); !state.List || state.Form || state.Actions {
		t.Fatalf("plugin cannot re-enable form/actions on closed post: %+v", state)
	}

	hideListBus := hook.NewBus()
	if err := hideListBus.OnOwned("test-plugin", "comment_area_state", 10, hook.FailOpen, func(ctx context.Context, args ...any) (any, error) {
		return map[string]any{"list": false, "form": true, "actions": true}, nil
	}); err != nil {
		t.Fatal(err)
	}
	openWithPlugin := &reqState{
		app: &App{bus: hideListBus}, ctx: context.Background(),
		opts: map[string]string{"comment_closed_posts": `[3]`}, cache: map[string]any{},
	}
	if state := openWithPlugin.commentAreaState(&Post{ID: 4}); state.List || !state.Form || !state.Actions {
		t.Fatalf("plugin filter must remain effective on open posts: %+v", state)
	}
}

func TestCommentWriteAllowedCoreClosure(t *testing.T) {
	perPost := commentTestState(map[string]string{"comment_closed_posts": `[3]`})
	for _, action := range []string{"create", "update", "delete"} {
		if perPost.commentWriteAllowed(action, 3, 11) {
			t.Errorf("per-post closed must deny %s", action)
		}
	}
	if !perPost.commentWriteAllowed("create", 4, 0) {
		t.Fatal("open post must allow comment write")
	}

	global := commentTestState(map[string]string{"comments_closed": "1"})
	for _, action := range []string{"create", "update", "delete"} {
		if global.commentWriteAllowed(action, 4, 0) {
			t.Errorf("global closure must deny %s", action)
		}
	}

	allowBus := hook.NewBus()
	if err := allowBus.OnOwned("test-plugin", "comment_write_allowed", 10, hook.FailClose, func(ctx context.Context, args ...any) (any, error) {
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	closedWithPlugin := &reqState{
		app: &App{bus: allowBus}, ctx: context.Background(),
		opts: map[string]string{"comment_closed_posts": `[3]`}, cache: map[string]any{},
	}
	if closedWithPlugin.commentWriteAllowed("create", 3, 0) {
		t.Fatal("core closure must block writes before plugin filters")
	}

	denyBus := hook.NewBus()
	if err := denyBus.OnOwned("test-plugin", "comment_write_allowed", 10, hook.FailClose, func(ctx context.Context, args ...any) (any, error) {
		return false, nil
	}); err != nil {
		t.Fatal(err)
	}
	openWithPlugin := &reqState{
		app: &App{bus: denyBus}, ctx: context.Background(),
		opts: map[string]string{}, cache: map[string]any{},
	}
	if openWithPlugin.commentWriteAllowed("create", 4, 0) {
		t.Fatal("plugin write filter must remain effective on open posts")
	}
}

func readCommentThemeFile(t *testing.T, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "web", "themes", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read theme file %s: %v", rel, err)
	}
	return string(raw)
}

func TestCommentSystemTemplateMarkersAndLabels(t *testing.T) {
	postEdit := readCommentThemeFile(t, "admin-default/templates/pages/post_edit.html")
	for _, marker := range []string{
		`<input type="checkbox" name="comments_closed" value="1"{{if .form.comments_closed}} checked{{end}}> 关闭评论`,
	} {
		if !strings.Contains(postEdit, marker) {
			t.Errorf("post_edit.html missing concise comment closure checkbox %q", marker)
		}
	}

	settingSite := readCommentThemeFile(t, "admin-default/templates/pages/setting_site.html")
	for _, marker := range []string{
		`<strong>关闭全站评论</strong>`,
		`name="comments_closed" value="1"`,
		`{{if eq .opts.comments_closed "1"}} checked{{end}}`,
	} {
		if !strings.Contains(settingSite, marker) {
			t.Errorf("setting_site.html missing concise global comment switch marker %q", marker)
		}
	}

	single := readCommentThemeFile(t, "default/templates/single.html")
	closedHint := regexp.MustCompile(`(?s)\{\{else\}\}\s*<p class="empty-tip">\{\{themeT "theme\.comment\.closed" "评论已关闭"\}\}</p>\s*\{\{end\}\}`)
	if !closedHint.MatchString(single) {
		t.Error("default single.html must show theme.comment.closed hint when comment form is hidden")
	}
}

func TestCommentSystemLanguagePackKeys(t *testing.T) {
	langsDir := filepath.Join("..", "..", "web", "themes", "default", "langs")
	packs, names := loadLangPacks(filepath.Join("..", "..", "web", "themes", "default"))
	langKeyPattern := regexp.MustCompile(`^theme\.[a-z0-9_]+(\.[a-z0-9_]+)+$`)
	for _, code := range []string{"zh_CN", "en_US"} {
		raw, err := os.ReadFile(filepath.Join(langsDir, code+".json"))
		if err != nil {
			t.Fatalf("read %s.json: %v", code, err)
		}
		if !json.Valid(raw) {
			t.Fatalf("%s.json is not valid JSON", code)
		}
		if names[code] == "" {
			t.Errorf("lang pack %s missing display name", code)
		}
		pack := packs[code]
		if pack == nil {
			t.Fatalf("lang pack %s failed to load", code)
		}
		if strings.TrimSpace(pack["theme.comment.closed"]) == "" {
			t.Errorf("lang pack %s missing theme.comment.closed", code)
		}
		if strings.TrimSpace(pack["theme.front.comment_closed"]) == "" {
			t.Errorf("lang pack %s missing theme.front.comment_closed", code)
		}
		for key, value := range pack {
			if key == "_name" || key == "_locale" {
				if strings.TrimSpace(value) == "" {
					t.Errorf("lang pack %s has empty %s", code, key)
				}
				continue
			}
			if !langKeyPattern.MatchString(key) {
				t.Errorf("lang pack %s has invalid key %q", code, key)
			}
			if strings.TrimSpace(value) == "" {
				t.Errorf("lang pack %s has empty value for %q", code, key)
			}
		}
	}
	for key := range packs["zh_CN"] {
		if _, ok := packs["en_US"][key]; !ok {
			t.Errorf("en_US.json missing key %q", key)
		}
	}
	for key := range packs["en_US"] {
		if _, ok := packs["zh_CN"][key]; !ok {
			t.Errorf("zh_CN.json missing key %q", key)
		}
	}
}
