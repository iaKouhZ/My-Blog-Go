package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/go-sql-driver/mysql"

	"myblog/internal/store"
)

func (a *App) adminDashboard(s *reqState) {
	if !s.requireCap("read") {
		return
	}
	stats := map[string]int64{}
	var logs []*LogEntry
	if s.isAdmin() {
		stats["posts"], _ = a.db.Query("posts").Where("is_page", "=", 0).Count(s.ctx)
		stats["published"], _ = a.db.Query("posts").Where("status", "=", "published").Where("is_page", "=", 0).Count(s.ctx)
		stats["comments"], _ = a.db.Query("comments").Where("status", "=", "published").Count(s.ctx)
		stats["pendingComments"], _ = a.db.Query("comments").Where("status", "=", "pending").Count(s.ctx)
		stats["users"], _ = a.db.Query("users").Count(s.ctx)
		stats["pendingPosts"], _ = a.db.Query("posts").Where("status", "=", "pending").Count(s.ctx)
		if s.checkCap("view_logs") {
			rows, err := a.db.Query("logs").OrderBy("id", "DESC").Limit(10, 0).Select(s.ctx)
			if err != nil {
				a.logError("dashboard log preview failed", err)
			}
			for _, r := range rows {
				logs = append(logs, logFromRow(r))
			}
			s.audit("security", "log.view", "success", map[string]any{"source": "dashboard"})
		}
	}
	a.renderAdmin(s, s.adminT("admin.menu.dashboard"), "dashboard", map[string]any{"stats": stats, "recentLogs": logs})
}

// ---------- posts ----------

func (a *App) adminPostList(s *reqState) {
	if !s.requireCap("edit_posts") {
		return
	}
	status := s.inputEnum("status", []string{"all", "published", "pending", "draft", "trash"}, "all", fromGet)
	typ := s.inputEnum("type", []string{"all", "post", "page"}, "all", fromGet)
	page := s.inputInt("page", 1, fromGet)
	if page < 1 {
		page = 1
	}
	const perPage = 15
	mk := func() *store.Query {
		q := a.db.Query("posts")
		if typ == "post" {
			q.Where("is_page", "=", 0)
		} else if typ == "page" {
			q.Where("is_page", "=", 1)
		}
		if status != "all" {
			q.Where("status", "=", status)
		}
		return q
	}
	total, err := mk().Count(s.ctx)
	if err != nil {
		a.logError("admin post count failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	totalPages := int((total + perPage - 1) / perPage)
	if totalPages < 1 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}
	rows, err := mk().OrderBy("is_top", "DESC").OrderBy("id", "DESC").Limit(perPage, (page-1)*perPage).Select(s.ctx)
	if err != nil {
		a.logError("admin post list failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	posts := make([]*Post, 0, len(rows))
	for _, r := range rows {
		posts = append(posts, postFromRow(r))
	}
	_ = s.attachPostAuthors(posts)
	a.renderAdmin(s, s.adminT("admin.menu.post"), "post_list", map[string]any{
		"posts": posts, "status": status, "type": typ, "page": page, "totalPages": totalPages, "total": total,
	})
}

func (a *App) adminPostTop(s *reqState) {
	if !s.requireCap("moderate_posts") {
		return
	}
	id := uint64(s.inputInt("id", 0, fromPost))
	status := s.inputEnum("status", []string{"all", "published", "pending", "draft", "trash"}, "all", fromPost)
	typ := s.inputEnum("type", []string{"all", "post", "page"}, "all", fromPost)
	back := "post/list"
	if status != "all" {
		back += "&status=" + status
	}
	if typ != "all" {
		back += "&type=" + typ
	}
	backURL := a.adminReturnURL(s, back)
	row, err := a.db.Query("posts").Where("id", "=", id).Where("is_page", "=", 0).First(s.ctx)
	if err != nil {
		a.logError("post top lookup failed", err)
	}
	post := postFromRow(row)
	if post == nil || post.Status != "published" {
		s.flashSet("error", s.adminT("admin.post.top_only_published"))
		s.redirect(backURL)
		return
	}
	next := 1
	if post.IsTop {
		next = 0
	}
	if _, err := a.db.Query("posts").Where("id", "=", id).Update(s.ctx, map[string]any{"is_top": next}); err != nil {
		a.logError("post top update failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	s.audit("content", "post.top", "success", map[string]any{"post_id": id, "is_top": next})
	if next == 1 {
		s.flashSet("success", s.adminT("admin.post.top_done"))
	} else {
		s.flashSet("success", s.adminT("admin.post.top_canceled"))
	}
	s.redirect(backURL)
}

func (a *App) adminCategoryRows(s *reqState) []*Category {
	rows, err := a.db.Query("categories").OrderBy("sort", "ASC").OrderBy("id", "ASC").Select(s.ctx)
	if err != nil {
		a.logError("load categories failed", err)
		return nil
	}
	out := make([]*Category, 0, len(rows))
	for _, r := range rows {
		out = append(out, categoryFromRow(r))
	}
	return out
}

func (a *App) adminPostEdit(s *reqState) {
	if !s.requireCap("edit_posts") {
		return
	}
	id := uint64(s.inputInt("id", 0, fromGet))
	var post *Post
	if id > 0 {
		row, err := a.db.Query("posts").Where("id", "=", id).First(s.ctx)
		if err != nil {
			a.logError("load post edit failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		post = postFromRow(row)
		if post == nil {
			s.flashSet("error", s.adminT("admin.post.not_found"))
			s.redirect(a.adminURL("post/list"))
			return
		}
		u := s.currentUser()
		if u == nil || (post.AuthorID != u.ID && !s.checkCap("edit_others_posts")) {
			a.adminForbidden(s, "cannot edit others post")
			return
		}
	}
	inNav := post != nil && s.navContains(post.ID)
	form := map[string]any{"id": uint64(0), "title": "", "slug": "", "content": "", "excerpt": "", "category_id": uint64(0), "cover": "", "status": "published", "is_page": false, "comments_closed": false}
	revision := ""
	if post != nil {
		form = map[string]any{"id": post.ID, "title": post.Title, "slug": post.Slug, "content": post.Content, "excerpt": post.Excerpt, "category_id": post.CategoryID, "cover": post.Cover, "status": post.Status, "is_page": post.IsPage, "comments_closed": s.commentPostClosed(post.ID)}
		revision = postRevision(post, inNav)
	}
	title := s.adminT("admin.post.add")
	if id > 0 {
		title = s.adminT("admin.post.edit_title")
	}
	a.renderAdmin(s, title, "post_edit", map[string]any{
		"form": form, "post": post, "categories": a.adminCategoryRows(s), "postAudit": s.opt("post_audit", "0") == "1",
		"inNav": inNav, "revision": revision, "saveError": "", "submitted": false,
	})
}

func (a *App) adminPostSave(s *reqState) {
	if !s.requireCap("edit_posts") {
		return
	}
	id := uint64(s.inputInt("id", 0, fromPost))
	title := s.inputText("title", "", 255, fromPost)
	slug := s.inputSlug("slug", "", fromPost)
	categoryID := uint64(s.inputInt("category_id", 0, fromPost))
	content, hasContent := s.postRaw("content", maxRequestBodyBytes)
	content = strings.ReplaceAll(strings.ReplaceAll(content, "\r\n", "\n"), "\r", "\n")
	content = strings.TrimPrefix(content, "\uFEFF")
	excerpt := s.inputText("excerpt", "", 500, fromPost)
	cover := s.inputText("cover", "", 255, fromPost)
	status := s.inputEnum("status", []string{"draft", "pending", "published"}, "published", fromPost)
	isPage := s.inputInt("is_page", 0, fromPost) == 1
	showInNav := s.inputInt("show_in_nav", 0, fromPost) == 1
	commentsClosed := s.inputInt("comments_closed", 0, fromPost) == 1
	revision := s.inputText("revision", "", 65, fromPost)
	ajax := s.inputInt("editor_ajax", 0, fromPost) == 1
	now := a.now()
	var slugValue any
	if slug != "" {
		slugValue = slug
	}
	data := map[string]any{
		"title": title, "slug": slugValue, "content": content, "excerpt": excerpt, "category_id": categoryID,
		"cover": cover, "status": status, "is_page": boolInt(isPage), "updated_at": now,
	}
	form := map[string]any{"id": id, "title": title, "slug": slug, "content": content, "excerpt": excerpt, "category_id": categoryID, "cover": cover, "status": status, "is_page": isPage, "comments_closed": commentsClosed}
	fail := func(key, extra string) {
		message := s.adminT(key) + extra
		if ajax {
			s.writeJSON(http.StatusOK, map[string]any{"saved": false, "message": message})
			return
		}
		if existingID := id; existingID > 0 {
			row, _ := a.db.Query("posts").Where("id", "=", existingID).First(s.ctx)
			if old := postFromRow(row); old != nil {
				u := s.currentUser()
				if u == nil || (old.AuthorID != u.ID && !s.checkCap("edit_others_posts")) {
					a.adminForbidden(s, "cannot edit others post")
					return
				}
			}
		}
		titleText := s.adminT("admin.post.add")
		if id > 0 {
			titleText = s.adminT("admin.post.edit_title")
		}
		a.renderAdmin(s, titleText, "post_edit", map[string]any{
			"form": form, "categories": a.adminCategoryRows(s), "postAudit": s.opt("post_audit", "0") == "1",
			"inNav": showInNav, "revision": revision, "saveError": message, "submitted": true,
		})
	}
	if !hasContent {
		fail("admin.post.save_failed", "")
		return
	}
	if excess := utf8.RuneCountInString(content) - 200000; excess > 0 {
		fail("admin.post.too_long", " "+strconv.Itoa(excess))
		return
	}
	if title == "" {
		fail("admin.post.title_required", "")
		return
	}
	if cover != "" && (strings.Contains(cover, "..") || !uploadImagePathPattern.MatchString(cover)) {
		fail("admin.post.cover_invalid", "")
		return
	}
	if slug != "" && isDigits(slug) {
		fail("admin.post.slug_numeric", "")
		return
	}
	if slug != "" {
		q := a.db.Query("posts").Where("slug", "=", slug)
		if id > 0 {
			q.Where("id", "!=", id)
		}
		if existing, err := q.Value(s.ctx, "id"); err == nil && existing != nil {
			fail("admin.post.slug_taken", "")
			return
		}
	}
	err := a.savePost(s, id, data, showInNav, commentsClosed, revision)
	if err != nil {
		code := "save_failed"
		var pwe *postWriteError
		if errors.As(err, &pwe) {
			code = pwe.code
		}
		var me *mysql.MySQLError
		if errors.As(err, &me) && me.Number == 1062 {
			code = "slug_taken"
		}
		switch code {
		case "forbidden":
			a.adminForbidden(s, "post write forbidden")
		case "busy":
			fail("admin.common.busy", "")
		case "conflict":
			fail("admin.post.conflict", "")
		case "public_only":
			fail("admin.post.public_only", "")
		case "not_found":
			fail("admin.post.not_found", "")
		case "invalid_data":
			fail("admin.post.save_failed", "")
		case "slug_taken":
			fail("admin.post.slug_taken", "")
		default:
			fail("admin.post.save_failed", "")
		}
		return
	}
	s.flashSet("success", s.adminT("admin.post.saved"))
	if ajax {
		s.writeJSON(http.StatusOK, map[string]any{"saved": true})
		return
	}
	s.redirect(a.adminURL("post/list"))
}

var uploadImagePathPattern = regexp.MustCompile(`(?i)^uploads/[A-Za-z0-9/._-]+\.(jpe?g|png|webp|gif)$`)

// postDataValidationError 标识 post_pre_save 过滤器返回的数据违反不可放宽的输入约束。
type postDataValidationError struct{ field string }

func (e *postDataValidationError) Error() string { return "invalid post field: " + e.field }

func filteredPostString(data map[string]any, key string, maxRunes int, allowEmpty bool) (string, error) {
	raw, ok := data[key]
	if !ok {
		return "", &postDataValidationError{key}
	}
	value, ok := raw.(string)
	if !ok || !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
		return "", &postDataValidationError{key}
	}
	if !allowEmpty && strings.TrimSpace(value) == "" {
		return "", &postDataValidationError{key}
	}
	if utf8.RuneCountInString(value) > maxRunes {
		return "", &postDataValidationError{key}
	}
	return value, nil
}

// validateFilteredPostData 在 post_pre_save 过滤器改写数据后重新校验输入边界与白名单，
// 防止插件绕过表单校验写入超长、非法封面或非法状态的数据。
func validateFilteredPostData(data map[string]any) error {
	if data == nil {
		return &postDataValidationError{"payload"}
	}
	if _, err := filteredPostString(data, "title", 255, false); err != nil {
		return err
	}
	if _, err := filteredPostString(data, "content", 200000, true); err != nil {
		return err
	}
	if _, err := filteredPostString(data, "excerpt", 500, true); err != nil {
		return err
	}
	cover, err := filteredPostString(data, "cover", 255, true)
	if err != nil {
		return err
	}
	if cover != "" && (strings.Contains(cover, "..") || !uploadImagePathPattern.MatchString(cover)) {
		return &postDataValidationError{"cover"}
	}
	status, err := filteredPostString(data, "status", 16, false)
	if err != nil {
		return err
	}
	if status != "draft" && status != "pending" && status != "published" {
		return &postDataValidationError{"status"}
	}
	if raw, exists := data["slug"]; exists && raw != nil {
		slug, ok := raw.(string)
		if !ok || slug == "" || !slugPattern.MatchString(slug) || isDigits(slug) {
			return &postDataValidationError{"slug"}
		}
	}
	if raw, exists := data["is_page"]; exists {
		valid := false
		switch v := raw.(type) {
		case int:
			valid = v == 0 || v == 1
		case int64:
			valid = v == 0 || v == 1
		case uint64:
			valid = v == 0 || v == 1
		case float64:
			valid = v == 0 || v == 1
		}
		if !valid {
			return &postDataValidationError{"is_page"}
		}
	}
	return nil
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

type postWriteError struct{ code string }

func (e *postWriteError) Error() string { return e.code }

func (a *App) savePost(s *reqState, postID uint64, data map[string]any, showInNav, commentsClosed bool, revision string) error {
	if !s.checkCap("edit_posts") {
		return &postWriteError{"forbidden"}
	}
	u := s.currentUser()
	if u == nil {
		return &postWriteError{"forbidden"}
	}
	isNew := postID == 0
	action := "post.update"
	if isNew {
		action = "post.create"
	}
	if filtered := s.app.applyFilterValue(s, "post_pre_save", data, postID, isNew); filtered == nil {
		s.audit("post", action, "fail", map[string]any{"post_id": postID, "reason": "hook_rejected"})
		return &postWriteError{"filter_denied"}
	} else if next, ok := filtered.(map[string]any); ok {
		data = next
	}
	if verr := validateFilteredPostData(data); verr != nil {
		field := "payload"
		var pde *postDataValidationError
		if errors.As(verr, &pde) {
			field = pde.field
		}
		s.audit("post", action, "fail", map[string]any{"post_id": postID, "reason": "filter_invalid", "field": field})
		return &postWriteError{"invalid_data"}
	}
	closedValue := ""
	err := a.db.WithLock(s.ctx, "post_navigation", 5, func() error {
		return a.db.WithTx(s.ctx, func(tx *store.Tx) error {
			var old *Post
			if !isNew {
				row, err := tx.Query("posts").Where("id", "=", postID).ForUpdate().First(s.ctx)
				if err != nil {
					return err
				}
				old = postFromRow(row)
				if old == nil {
					return &postWriteError{"not_found"}
				}
				if old.AuthorID != u.ID && !s.checkCap("edit_others_posts") {
					return &postWriteError{"forbidden"}
				}
			}
			rawNav, err := tx.Query("options").Where("option_key", "=", "nav_page_ids").Value(s.ctx, "option_value")
			if err != nil {
				return err
			}
			nav := parseNavIDs(toStringValue(rawNav))
			if old != nil && !subtleCompare(postRevision(old, containsUint64(nav, postID)), revision) {
				return &postWriteError{"conflict"}
			}
			if s.opt("post_audit", "0") == "1" && !s.checkCap("moderate_posts") {
				status := stringValue(data["status"])
				if old != nil && old.Status == "published" {
					if status != "published" {
						return &postWriteError{"public_only"}
					}
				} else if status == "published" {
					data["status"] = "pending"
				}
			}
			if isNew {
				data["author_id"] = u.ID
				data["views"] = 0
				data["is_top"] = 0
				data["created_at"] = a.now()
				id, err := tx.Query("posts").Insert(s.ctx, data)
				if err != nil {
					return err
				}
				postID = uint64(id)
			} else {
				if _, err := tx.Query("posts").Where("id", "=", postID).Update(s.ctx, data); err != nil {
					return err
				}
			}
			nav = removeUint64(nav, postID)
			if boolIntValue(data["is_page"]) == 1 && showInNav {
				nav = append(nav, postID)
			}
			nav = uniqueUint64(nav)
			encodedNav, _ := json.Marshal(nav)
			if _, err := tx.Query("options").Upsert(s.ctx, map[string]any{"option_key": "nav_page_ids", "option_value": string(encodedNav)}, []string{"option_value"}); err != nil {
				return err
			}
			rawClosed, err := tx.Query("options").Where("option_key", "=", "comment_closed_posts").Value(s.ctx, "option_value")
			if err != nil {
				return err
			}
			closed := commentClosedListWith(toStringValue(rawClosed), postID, commentsClosed)
			encodedClosed, _ := json.Marshal(closed)
			if _, err := tx.Query("options").Upsert(s.ctx, map[string]any{"option_key": "comment_closed_posts", "option_value": string(encodedClosed)}, []string{"option_value"}); err != nil {
				return err
			}
			closedValue = string(encodedClosed)
			return nil
		})
	})
	if err != nil {
		reason := "write_failed"
		var pwe *postWriteError
		if errors.As(err, &pwe) && pwe.code == "forbidden" {
			// 权限拒绝也写入失败审计，随后按机器码返回。
			reason = "forbidden"
		}
		s.audit("post", action, "fail", map[string]any{"post_id": postID, "reason": reason})
		return err
	}
	if s.opts != nil && closedValue != "" {
		s.opts["comment_closed_posts"] = closedValue
	}
	s.audit("post", action, "success", map[string]any{"post_id": postID, "title": stringValue(data["title"]), "status": stringValue(data["status"])})
	s.app.doAction(s, "post_saved", postID, data, isNew)
	return nil
}

func boolIntValue(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	}
	return 0
}

func parseNavIDs(raw string) []uint64 {
	var ids []uint64
	if raw == "" {
		return ids
	}
	var anyList []any
	if json.Unmarshal([]byte(raw), &anyList) != nil {
		return ids
	}
	for _, v := range anyList {
		switch x := v.(type) {
		case float64:
			if x > 0 {
				ids = append(ids, uint64(x))
			}
		case string:
			if n, err := strconv.ParseUint(x, 10, 64); err == nil && n > 0 {
				ids = append(ids, n)
			}
		}
	}
	return uniqueUint64(ids)
}

func containsUint64(list []uint64, v uint64) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func removeUint64(list []uint64, v uint64) []uint64 {
	out := make([]uint64, 0, len(list))
	for _, x := range list {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}

func uniqueUint64(list []uint64) []uint64 {
	if list == nil {
		return []uint64{}
	}
	seen := map[uint64]bool{}
	out := make([]uint64, 0, len(list))
	for _, x := range list {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

func (a *App) adminPostDelete(s *reqState) {
	if !s.requireCap("delete_posts") {
		return
	}
	id := uint64(s.inputInt("id", 0, fromPost))
	if id > 0 {
		if _, err := a.db.Query("posts").Where("id", "=", id).Update(s.ctx, map[string]any{"status": "trash"}); err != nil {
			a.logError("post trash failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		s.audit("content", "post.delete", "success", map[string]any{"post_id": id})
		s.flashSet("success", s.adminT("admin.post.trashed"))
	}
	s.redirect(a.adminReturnURL(s, "post/list&status=trash"))
}

func (a *App) adminPostRestore(s *reqState) {
	if !s.requireCap("delete_posts") {
		return
	}
	id := uint64(s.inputInt("id", 0, fromPost))
	if id > 0 {
		affected, err := a.db.Query("posts").Where("id", "=", id).Where("status", "=", "trash").Update(s.ctx, map[string]any{"status": "draft"})
		if err != nil {
			a.logError("post restore failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		if affected > 0 {
			s.audit("content", "post.restore", "success", map[string]any{"post_id": id})
			s.flashSet("success", s.adminT("admin.post.restored"))
		}
	}
	s.redirect(a.adminReturnURL(s, "post/list&status=trash"))
}

func (a *App) adminPostDestroy(s *reqState) {
	if !s.requireCap("delete_posts") {
		return
	}
	id := uint64(s.inputInt("id", 0, fromPost))
	if id > 0 {
		deleted, err := a.destroyPost(s, id)
		if err != nil {
			var pwe *postWriteError
			if errors.As(err, &pwe) && pwe.code == "busy" {
				s.flashSet("error", s.adminT("admin.common.busy"))
			} else {
				a.logError("post destroy failed", err)
				s.flashSet("error", s.adminT("admin.post.save_failed"))
			}
		} else if deleted {
			s.flashSet("success", s.adminT("admin.post.destroyed"))
		}
	}
	s.redirect(a.adminReturnURL(s, "post/list&status=trash"))
}

func (a *App) destroyPost(s *reqState, postID uint64) (bool, error) {
	if !s.checkCap("delete_posts") {
		return false, &postWriteError{"forbidden"}
	}
	deleted := false
	closedValue := ""
	err := a.db.WithLock(s.ctx, "post_navigation", 5, func() error {
		return a.db.WithTx(s.ctx, func(tx *store.Tx) error {
			row, err := tx.Query("posts").Where("id", "=", postID).Where("status", "=", "trash").ForUpdate().First(s.ctx)
			if err != nil {
				return err
			}
			if postFromRow(row) == nil {
				return nil
			}
			if _, err := tx.Query("comments").Where("post_id", "=", postID).Delete(s.ctx); err != nil {
				return err
			}
			if _, err := tx.Query("posts").Where("id", "=", postID).Delete(s.ctx); err != nil {
				return err
			}
			rawNav, err := tx.Query("options").Where("option_key", "=", "nav_page_ids").Value(s.ctx, "option_value")
			if err != nil {
				return err
			}
			if rawNav != nil {
				nav := removeUint64(parseNavIDs(toStringValue(rawNav)), postID)
				encoded, _ := json.Marshal(nav)
				if _, err := tx.Query("options").Where("option_key", "=", "nav_page_ids").Update(s.ctx, map[string]any{"option_value": string(encoded)}); err != nil {
					return err
				}
			}
			rawClosed, err := tx.Query("options").Where("option_key", "=", "comment_closed_posts").Value(s.ctx, "option_value")
			if err != nil {
				return err
			}
			if rawClosed != nil {
				closed := commentClosedListWith(toStringValue(rawClosed), postID, false)
				encoded, _ := json.Marshal(closed)
				if _, err := tx.Query("options").Where("option_key", "=", "comment_closed_posts").Update(s.ctx, map[string]any{"option_value": string(encoded)}); err != nil {
					return err
				}
				closedValue = string(encoded)
			}
			deleted = true
			return nil
		})
	})
	if errors.Is(err, store.ErrLockTimeout) {
		s.audit("post", "post.destroy", "fail", map[string]any{"post_id": postID, "reason": "lock_timeout"})
		return false, &postWriteError{"busy"}
	}
	if err != nil {
		s.audit("post", "post.destroy", "fail", map[string]any{"post_id": postID, "reason": "write_failed"})
		return false, err
	}
	if deleted {
		if s.opts != nil && closedValue != "" {
			s.opts["comment_closed_posts"] = closedValue
		}
		s.audit("post", "post.destroy", "success", map[string]any{"post_id": postID})
		s.app.doAction(s, "post_deleted", postID)
	} else {
		s.audit("post", "post.destroy", "fail", map[string]any{"post_id": postID, "reason": "not_in_trash"})
	}
	return deleted, nil
}

func (a *App) adminPostAudit(s *reqState) {
	if !s.requireCap("moderate_posts") {
		return
	}
	id := uint64(s.inputInt("id", 0, fromPost))
	decision := s.inputEnum("decision", []string{"approve", "reject"}, "", fromPost)
	row, err := a.db.Query("posts").Where("id", "=", id).Where("status", "=", "pending").First(s.ctx, "id")
	if err != nil {
		a.logError("post audit lookup failed", err)
	}
	if row != nil && decision != "" {
		next := "draft"
		if decision == "approve" {
			next = "published"
		}
		if _, err := a.db.Query("posts").Where("id", "=", id).Update(s.ctx, map[string]any{"status": next, "updated_at": a.now()}); err != nil {
			a.logError("post audit update failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		s.audit("post", "post.audit", "success", map[string]any{"post_id": id, "decision": decision})
		if decision == "approve" {
			s.flashSet("success", s.adminT("admin.post.approved"))
		} else {
			s.flashSet("success", s.adminT("admin.post.rejected"))
		}
	}
	s.redirect(a.adminReturnURL(s, "post/list&status=pending"))
}

// ---------- comments ----------

func (a *App) adminCommentQuery(s *reqState, status string) *store.Query {
	q := a.db.Query("comments")
	if status != "all" {
		q.Where("status", "=", status)
	}
	author := s.inputText("author", "", 32, fromGet)
	if author != "" {
		if isDigits(author) {
			n, _ := strconv.ParseUint(author, 10, 64)
			q.Where("user_id", "=", n)
		} else {
			users, err := a.db.Query("users").LikeAny([]string{"username", "nickname"}, author).Select(s.ctx, "id")
			if err != nil {
				a.logError("admin comment author lookup failed", err)
			}
			ids := make([]any, 0, len(users))
			for _, u := range users {
				ids = append(ids, u.Int64("id"))
			}
			q.WhereIn("user_id", ids)
		}
	}
	if postID := s.inputInt("post_id", 0, fromGet); postID > 0 {
		q.Where("post_id", "=", postID)
	}
	from, to := s.filterDateRange(fromGet)
	if from != "" {
		q.Where("created_at", ">=", from+" 00:00:00")
	}
	if to != "" {
		q.Where("created_at", "<=", to+" 23:59:59")
	}
	return q
}

func (s *reqState) filterDateRange(scope inputScope) (string, string) {
	from := s.inputText("from", "", 10, scope)
	to := s.inputText("to", "", 10, scope)
	valid := regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
	if !valid.MatchString(from) {
		from = ""
	}
	if !valid.MatchString(to) {
		to = ""
	}
	if from == "" && to == "" {
		_, hasFrom := s.rawInput("from", scope)
		_, hasTo := s.rawInput("to", scope)
		if !hasFrom && !hasTo {
			now := s.app.now()
			to = now.Format("2006-01-02")
			from = now.AddDate(0, -1, 0).Format("2006-01-02")
		}
	}
	return from, to
}

func (a *App) adminCommentList(s *reqState) {
	if !s.requireCap("manage_comments") {
		return
	}
	status := s.inputEnum("status", []string{"all", "published", "pending", "trash"}, "all", fromGet)
	page := s.inputInt("page", 1, fromGet)
	if page < 1 {
		page = 1
	}
	const perPage = 20
	total, err := a.adminCommentQuery(s, status).Count(s.ctx)
	if err != nil {
		a.logError("admin comment count failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	totalPages := int((total + perPage - 1) / perPage)
	if totalPages < 1 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}
	rows, err := a.adminCommentQuery(s, status).OrderBy("id", "DESC").Limit(perPage, (page-1)*perPage).Select(s.ctx)
	if err != nil {
		a.logError("admin comment list failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	comments := make([]*Comment, 0, len(rows))
	userIDs, postIDs := map[uint64]bool{}, map[uint64]bool{}
	for _, r := range rows {
		c := commentFromRow(r)
		comments = append(comments, c)
		userIDs[c.UserID] = true
		postIDs[c.PostID] = true
	}
	_ = s.attachCommentAuthors(comments)
	postMap := map[uint64]*Post{}
	if len(postIDs) > 0 {
		vals := make([]any, 0, len(postIDs))
		for id := range postIDs {
			vals = append(vals, id)
		}
		prs, err := a.db.Query("posts").WhereIn("id", vals).Select(s.ctx, "id", "title", "slug")
		if err != nil {
			a.logError("admin comment posts lookup failed", err)
		}
		for _, r := range prs {
			postMap[uint64(r.Int64("id"))] = postFromRow(r)
		}
	}
	for _, c := range comments {
		if p := postMap[c.PostID]; p != nil {
			c.PostTitle = p.Title
			c.PostSlug = p.Slug
		}
	}
	from, to := s.filterDateRange(fromGet)
	a.renderAdmin(s, s.adminT("admin.menu.comment"), "comment_list", map[string]any{
		"comments": comments, "status": status, "page": page, "totalPages": totalPages, "total": total,
		"fAuthor": s.inputText("author", "", 32, fromGet), "fPostId": s.inputInt("post_id", 0, fromGet), "fFrom": from, "fTo": to,
	})
}

func (a *App) adminCommentAudit(s *reqState) {
	if !s.requireCap("moderate_comments") {
		return
	}
	id := uint64(s.inputInt("id", 0, fromPost))
	decision := s.inputEnum("decision", []string{"approve", "reject"}, "", fromPost)
	if id > 0 && decision != "" {
		next := "trash"
		if decision == "approve" {
			next = "published"
		}
		if _, err := a.db.Query("comments").Where("id", "=", id).Update(s.ctx, map[string]any{"status": next}); err != nil {
			a.logError("comment audit failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		s.audit("comment", "comment.audit", "success", map[string]any{"comment_id": id, "decision": decision})
		if decision == "approve" {
			s.flashSet("success", s.adminT("admin.comment.approved"))
		} else {
			s.flashSet("success", s.adminT("admin.comment.rejected"))
		}
	}
	s.redirect(a.adminReturnURL(s, "comment/list&status=pending"))
}

func (a *App) adminCommentDelete(s *reqState) {
	if !s.requireCap("manage_comments") {
		return
	}
	id := uint64(s.inputInt("id", 0, fromPost))
	if id > 0 {
		if _, err := a.db.Query("comments").Where("id", "=", id).Update(s.ctx, map[string]any{"status": "trash"}); err != nil {
			a.logError("admin comment trash failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		s.audit("comment", "comment.delete", "success", map[string]any{"comment_id": id})
		s.flashSet("success", s.adminT("admin.comment.trashed"))
	}
	s.redirect(a.adminReturnURL(s, "comment/list"))
}

func (a *App) adminCommentRestore(s *reqState) {
	if !s.requireCap("manage_comments") {
		return
	}
	id := uint64(s.inputInt("id", 0, fromPost))
	if id > 0 {
		next := "published"
		if s.opt("comment_audit", "0") == "1" {
			next = "pending"
		}
		if _, err := a.db.Query("comments").Where("id", "=", id).Where("status", "=", "trash").Update(s.ctx, map[string]any{"status": next}); err != nil {
			a.logError("admin comment restore failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		s.audit("comment", "comment.restore", "success", map[string]any{"comment_id": id, "status": next})
		if next == "pending" {
			s.flashSet("success", s.adminT("admin.comment.restored_pending"))
		} else {
			s.flashSet("success", s.adminT("admin.comment.restored"))
		}
	}
	s.redirect(a.adminReturnURL(s, "comment/list&status=trash"))
}

// ---------- categories ----------

func (a *App) adminCategoryList(s *reqState) {
	if !s.requireCap("manage_categories") {
		return
	}
	cats := a.adminCategoryRows(s)
	counts, err := a.db.Query("posts").Where("is_page", "=", 0).CountsBy(s.ctx, "category_id")
	if err != nil {
		a.logError("category counts failed", err)
	}
	for _, c := range cats {
		c.Count = int(counts[fmt.Sprint(c.ID)])
	}
	editID := uint64(s.inputInt("id", 0, fromGet))
	editForm := map[string]any{"id": uint64(0), "name": "", "slug": "", "description": "", "sort": 0}
	for _, c := range cats {
		if editID > 0 && c.ID == editID {
			editForm = map[string]any{"id": c.ID, "name": c.Name, "slug": c.Slug, "description": c.Description, "sort": c.Sort}
		}
	}
	a.renderAdmin(s, s.adminT("admin.menu.category"), "category_list", map[string]any{"categories": cats, "editForm": editForm})
}

func (a *App) adminCategorySave(s *reqState) {
	if !s.requireCap("manage_categories") {
		return
	}
	id := uint64(s.inputInt("id", 0, fromPost))
	name := s.inputText("name", "", 64, fromPost)
	slug := s.inputSlug("slug", "", fromPost)
	desc := s.inputText("description", "", 255, fromPost)
	sortOrder := s.inputInt("sort", 0, fromPost)
	if name == "" {
		s.flashSet("error", s.adminT("admin.category.name_required"))
		s.redirect(a.adminURL("category/list"))
		return
	}
	if slug == "" {
		s.flashSet("error", s.adminT("admin.category.slug_required"))
		s.redirect(a.adminURL("category/list"))
		return
	}
	q := a.db.Query("categories").Where("slug", "=", slug)
	if id > 0 {
		q.Where("id", "!=", id)
	}
	if existing, err := q.Value(s.ctx, "id"); err == nil && existing != nil {
		s.flashSet("error", s.adminT("admin.category.slug_taken"))
		s.redirect(a.adminURL("category/list"))
		return
	}
	data := map[string]any{"name": name, "slug": slug, "description": desc, "sort": sortOrder}
	if id > 0 {
		if _, err := a.db.Query("categories").Where("id", "=", id).Update(s.ctx, data); err != nil {
			a.logError("category update failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		s.audit("setting", "category.update", "success", map[string]any{"category_id": id, "name": name})
	} else {
		newID, err := a.db.Query("categories").Insert(s.ctx, data)
		if err != nil {
			a.logError("category insert failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		s.audit("setting", "category.create", "success", map[string]any{"category_id": newID, "name": name})
	}
	s.flashSet("success", s.adminT("admin.post.saved"))
	s.redirect(a.adminURL("category/list"))
}

func (a *App) adminCategoryDelete(s *reqState) {
	if !s.requireCap("manage_categories") {
		return
	}
	id := uint64(s.inputInt("id", 0, fromPost))
	if id > 0 {
		used, err := a.db.Query("posts").Where("category_id", "=", id).Count(s.ctx)
		if err != nil {
			a.logError("category usage count failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		if used > 0 {
			s.flashSet("error", s.adminT("admin.category.in_use", used))
		} else {
			if _, err := a.db.Query("categories").Where("id", "=", id).Delete(s.ctx); err != nil {
				a.logError("category delete failed", err)
				a.writeInternalError(s.w, s.r)
				return
			}
			s.audit("setting", "category.delete", "success", map[string]any{"category_id": id})
			s.flashSet("success", s.adminT("admin.category.deleted"))
		}
	}
	s.redirect(a.adminReturnURL(s, "category/list"))
}
