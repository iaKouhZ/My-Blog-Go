package app

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func renderAdminViewForUI(t *testing.T, view string, data map[string]any) string {
	t.Helper()
	a := &App{cfg: configForTest(), loc: time.Local}
	req := httptest.NewRequest(http.MethodGet, "/admin/"+view, nil)
	user := &User{ID: 1, Username: "admin", Nickname: "管理员", Email: "admin@example.com", Phone: "13800001111", Role: "admin", Status: 1}
	s := &reqState{
		app: a, r: req, ctx: req.Context(),
		opts: map[string]string{}, cache: map[string]any{},
		sess:   &Session{CSRF: "ui-test-csrf-token", Extra: map[string]string{}},
		loaded: true, user: user,
	}
	data["pageTitle"] = view
	out, err := a.executeAdminTheme(s, "admin-default", view, data)
	if err != nil {
		t.Fatalf("render admin view %s: %v", view, err)
	}
	return string(out)
}

func TestNavRowOrderNormalizesDragOrderAndDeletions(t *testing.T) {
	none := func(int) bool { return false }
	cases := []struct {
		name    string
		raw     string
		total   int
		deleted map[int]bool
		want    []int
	}{
		{name: "reorder", raw: "2,0,1", total: 3, want: []int{2, 0, 1}},
		{name: "duplicate kept once", raw: "1,1,0,1", total: 3, want: []int{1, 0, 2}},
		{name: "invalid and out of range ignored", raw: "abc,-1,3,,1,2", total: 3, want: []int{1, 2, 0}},
		{name: "huge overflow token ignored", raw: "999999999999999999999999999999,10,-2,0", total: 3, want: []int{0, 1, 2}},
		{name: "empty fallback", raw: "", total: 3, want: []int{0, 1, 2}},
		{name: "blank tokens fallback", raw: " , , ", total: 3, want: []int{0, 1, 2}},
		{name: "partial order appends missing ascending", raw: "2", total: 4, want: []int{2, 0, 1, 3}},
		{name: "trimmed tokens", raw: " 2 , 0 ", total: 3, want: []int{2, 0, 1}},
		{name: "zero total", raw: "0,1", total: 0, want: []int{}},
		{name: "deleted row skipped in reordered result", raw: "2,3,0,1", total: 4, deleted: map[int]bool{2: true}, want: []int{3, 0, 1}},
		{name: "deleted child skipped", raw: "2,3,0,1", total: 4, deleted: map[int]bool{1: true}, want: []int{2, 3, 0}},
		{name: "all deleted yields empty", raw: "1,0", total: 2, deleted: map[int]bool{0: true, 1: true}, want: []int{}},
		{name: "deleted row from fallback order skipped", raw: "", total: 3, deleted: map[int]bool{1: true}, want: []int{0, 2}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			deleted := none
			if tc.deleted != nil {
				deleted = func(i int) bool { return tc.deleted[i] }
			}
			got := navRowOrder(tc.raw, tc.total, deleted)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("navRowOrder(%q, %d) = %v, want %v", tc.raw, tc.total, got, tc.want)
			}
		})
	}
}

func pluginCardFragment(t *testing.T, page, slug string) string {
	t.Helper()
	for _, chunk := range strings.Split(page, `<div class="plugin-card`) {
		if strings.Contains(chunk, ">"+slug+" · v") {
			return chunk
		}
	}
	t.Fatalf("plugin card %q not found in rendered plugin list", slug)
	return ""
}

func TestAdminPluginListUninstallForInactiveAndActive(t *testing.T) {
	page := renderAdminViewForUI(t, "plugin_list", map[string]any{
		"plugins": []pluginListing{
			{Slug: "demo-off", Name: "Demo Off", Version: "1.0.0", Runtime: "L2", Active: false, HasSettings: true},
			{Slug: "demo-on", Name: "Demo On", Version: "1.0.0", Runtime: "L2", Active: true, HasSettings: true},
			{Slug: "smtp-mailer", Name: "SMTP", Version: "1.0.0", Runtime: "L1", Active: false, Builtin: true},
		},
		"mediaApproval":     map[string]imgApprovalInfo{},
		"wasmGrants":        map[string]wasmGrantInfo{},
		"signatures":        map[string]packageSignatureState{},
		"signatureRequired": false,
		"orphans":           []string{},
		"uploadLimitMB":     10,
	})

	offCard := pluginCardFragment(t, page, "demo-off")
	for _, marker := range []string{`action="/admin/plugin/uninstall"`, `data-confirm-password`, `name="slug" value="demo-off"`, `plugin/activate`, `卸载`} {
		if !strings.Contains(offCard, marker) {
			t.Errorf("inactive non-builtin plugin card missing %q:\n%s", marker, offCard)
		}
	}
	for _, unwanted := range []string{`plugin/deactivate`, `type="submit">禁用<`} {
		if strings.Contains(offCard, unwanted) {
			t.Errorf("inactive non-builtin plugin card must not render %q:\n%s", unwanted, offCard)
		}
	}

	onCard := pluginCardFragment(t, page, "demo-on")
	for _, marker := range []string{`action="/admin/plugin/deactivate"`, `plugin/page`, `action="/admin/plugin/uninstall"`, `卸载`} {
		if !strings.Contains(onCard, marker) {
			t.Errorf("active non-builtin plugin card missing %q:\n%s", marker, onCard)
		}
	}

	builtinCard := pluginCardFragment(t, page, "smtp-mailer")
	if strings.Contains(builtinCard, `plugin/uninstall`) {
		t.Errorf("builtin plugin card must not render uninstall form:\n%s", builtinCard)
	}
	if !strings.Contains(builtinCard, `plugin/activate`) {
		t.Errorf("inactive builtin plugin card should keep activation form:\n%s", builtinCard)
	}
	if got := strings.Count(page, `plugin/uninstall`); got != 2 {
		t.Errorf("uninstall forms rendered = %d, want 2 (inactive and active non-builtin)", got)
	}
}

func TestAdminSettingNavRendersOrderAndTopLevelHandles(t *testing.T) {
	page := renderAdminViewForUI(t, "setting_nav", map[string]any{
		"rows": []navFlatRow{
			{Index: 0, Title: "首页", URL: "/", Parent: -1},
			{Index: 1, Title: "子项", URL: "/child", Parent: 0},
			{Index: 2, Title: "关于", URL: "/about", Parent: -1},
		},
		"total": 3,
	})
	if !strings.Contains(page, `name="nav_order" value="0,1,2"`) {
		t.Errorf("setting_nav missing hidden nav_order with initial row order:\n%s", page)
	}
	if !strings.Contains(page, "拖动顶级项手柄可排序") {
		t.Error("setting_nav missing concise drag sort hint")
	}
	if got := strings.Count(page, `class="nav-drag-handle"`); got != 2 {
		t.Errorf("drag handles rendered = %d, want 2 (top-level rows only)", got)
	}
	topCard := strings.Split(page, `<div class="card settings-card">`)[1]
	rows := strings.Split(topCard, `<tr data-row=`)
	if len(rows) < 4 {
		t.Fatalf("expected 3 nav rows in rendered table, got %d segments", len(rows)-1)
	}
	for _, segment := range rows[1:4] {
		hasHandle := strings.Contains(segment, `class="nav-drag-handle"`)
		switch {
		case strings.HasPrefix(segment, `"0"`):
			if !hasHandle {
				t.Error("top-level row 0 missing drag handle")
			}
		case strings.HasPrefix(segment, `"1"`):
			if !strings.Contains(segment, `data-parent="0"`) || hasHandle {
				t.Errorf("child row must stay undraggable without handle: %.220s", segment)
			}
		case strings.HasPrefix(segment, `"2"`):
			if !hasHandle {
				t.Error("top-level row 2 missing drag handle")
			}
		}
	}
}

func TestAdminSettingNavDragSortTemplateAndAssetMarkers(t *testing.T) {
	tpl := readAdminThemeFile(t, "templates/pages/setting_nav.html")
	for _, marker := range []string{
		`name="nav_order"`,
		`{{range $i, $row := .rows}}`,
		`{{$row.Index}}`,
		`data-row="{{.Index}}"`,
		`data-parent="{{.Parent}}"`,
		`draggable="true"`,
		`title="拖动排序"`,
		`aria-label="拖动排序"`,
		`拖动顶级项手柄可排序`,
	} {
		if !strings.Contains(tpl, marker) {
			t.Errorf("setting_nav.html missing drag-sort marker %q", marker)
		}
	}
	handleCondition := regexp.MustCompile(`\{\{if eq \.Parent -1\}\}[^\n]*class="nav-drag-handle"[^\n]*\{\{end\}\}`)
	if !handleCondition.MatchString(tpl) {
		t.Error("setting_nav.html drag handle must be guarded by Parent == -1 condition")
	}
	if got := strings.Count(tpl, "nav-drag-handle"); got != 1 {
		t.Errorf("setting_nav.html drag handle occurrences = %d, want 1 (top-level branch only)", got)
	}

	js := readAdminThemeFile(t, "assets/admin.js")
	for _, marker := range []string{
		"function initNavSort()",
		"initNavSort();",
		`.nav-drag-handle`,
		`input[name="nav_order"]`,
		`getAttribute("data-parent")`,
		`=== "-1"`,
		`"dragstart"`,
		`"dragover"`,
		`"drop"`,
		`"dragend"`,
		`is-dragging`,
		`is-drop-before`,
		`is-drop-after`,
		`updateOrder()`,
		`insertBefore`,
	} {
		if !strings.Contains(js, marker) {
			t.Errorf("admin.js missing nav drag-sort marker %q", marker)
		}
	}
	if !regexp.MustCompile(`(?s)function initPage\(\).*?initNavSort\(\);`).MatchString(js) {
		t.Error("admin.js initPage must call initNavSort()")
	}

	css := readAdminThemeFile(t, "assets/admin.css")
	for _, marker := range []string{
		".nav-drag-handle",
		"cursor: grab",
		"cursor: grabbing",
		".nav-table tr.is-dragging",
		".nav-table tr.is-drop-before",
		".nav-table tr.is-drop-after",
	} {
		if !strings.Contains(css, marker) {
			t.Errorf("admin.css missing nav drag-sort marker %q", marker)
		}
	}
}
