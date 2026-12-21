package app

import (
	"encoding/json"
	"net/http"
	"strings"
)

type commentAreaState struct {
	List    bool
	Form    bool
	Actions bool
}

func (c commentAreaState) mapValue() map[string]any {
	return map[string]any{"list": c.List, "form": c.Form, "actions": c.Actions}
}

// commentsClosedGlobally 返回站点是否全站关闭评论；缺省值 0 视为开放。
func (s *reqState) commentsClosedGlobally() bool {
	return s.opt("comments_closed", "0") == "1"
}

// commentPostClosed 判断文章是否在单篇关闭评论清单中。
func (s *reqState) commentPostClosed(postID uint64) bool {
	return postID > 0 && containsUint64(parseNavIDs(s.opt("comment_closed_posts", "")), postID)
}

// commentClosedForPost 是内核评论关闭状态的唯一判定：全站关闭或单篇关闭均视为关闭。
func (s *reqState) commentClosedForPost(postID uint64) bool {
	return s.commentsClosedGlobally() || s.commentPostClosed(postID)
}

// commentClosedListWith 在关闭清单上设置或移除文章 ID，复用导航 ID 的解析与去重规则。
func commentClosedListWith(raw string, postID uint64, closed bool) []uint64 {
	ids := removeUint64(parseNavIDs(raw), postID)
	if closed && postID > 0 {
		ids = append(ids, postID)
	}
	return uniqueUint64(ids)
}

// commentAreaState 先经插件过滤，再由内核关闭状态收窄可见能力；已有评论列表保持可见。
func (s *reqState) commentAreaState(post *Post) commentAreaState {
	state := commentAreaState{List: true, Form: true, Actions: true}
	if post == nil {
		return state
	}
	if filtered, ok := s.app.applyFilterValue(s, "comment_area_state", state.mapValue(), post).(map[string]any); ok {
		state.List, _ = filtered["list"].(bool)
		state.Form, _ = filtered["form"].(bool)
		state.Actions, _ = filtered["actions"].(bool)
	}
	if s.commentClosedForPost(post.ID) {
		state.Form = false
		state.Actions = false
	}
	return state
}

// commentWriteAllowed 在插件过滤前先执行内核关闭拦截，隐藏表单与禁用按钮仅为体验层。
// 拦截型过滤器异常（error/panic/超时/运行时关闭）按 fail-close 拒绝写入，不允许旁路。
func (s *reqState) commentWriteAllowed(action string, postID, commentID uint64) bool {
	if s.commentClosedForPost(postID) {
		return false
	}
	result := s.app.applyFilterValue(s, "comment_write_allowed", true, action, postID, commentID)
	if result == nil {
		return false
	}
	allowed, ok := result.(bool)
	if !ok {
		return false
	}
	return allowed
}

func (s *reqState) commentBeforeSave(data map[string]any) map[string]any {
	v := s.app.applyFilterValue(s, "comment_before_save", data)
	if out, ok := v.(map[string]any); ok {
		return out
	}
	return nil
}

func (s *reqState) requireCap(capability string) bool {
	if s.checkCap(capability) {
		return true
	}
	s.audit("security", "cap.denied:"+capability, "fail", map[string]any{})
	s.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	s.w.WriteHeader(http.StatusForbidden)
	_, _ = s.w.Write([]byte("403 Forbidden: insufficient permission"))
	return false
}

func (s *reqState) checkCommentQuota() bool {
	uid := uint64(0)
	if u := s.currentUser(); u != nil {
		uid = u.ID
	}
	identity := "user:" + fmtUint(uid)
	if !s.app.rateAllowFor(s.ctx, "comment", identity, 10, 60) ||
		!s.app.rateAllowFor(s.ctx, "comment", identity, 200, 86400) ||
		!s.app.rateAllowIP(s.ctx, "comment_write", clientIP(s.r, s.opts), 30) {
		if s.app.rateAllowFor(s.ctx, "comment_denied", identity, 1, 60) {
			s.audit("comment", "comment.throttled", "fail", map[string]any{})
		}
		s.tooManyRequests()
		return false
	}
	return true
}

func (s *reqState) commentPostURL(c *Comment, anchor string) string {
	row, err := s.app.db.Query("posts").Where("id", "=", c.PostID).First(s.ctx, "id", "slug")
	if err != nil {
		s.app.logError("comment post lookup failed", err)
		return s.app.urlFor(s, "home", nil)
	}
	if row == nil {
		return s.app.urlFor(s, "home", nil)
	}
	uid := uint64(0)
	if u := s.currentUser(); u != nil {
		uid = u.ID
	}
	return s.app.urlFor(s, "post", map[string]any{
		"slug": row.Str("slug"), "id": row.Int64("id"), "comment_page": s.commentPageOf(c, uid),
	}) + anchor
}

func (a *App) handleCommentSave(s *reqState) {
	if s.r.Method != http.MethodPost {
		s.redirect(a.urlFor(s, "home", nil))
		return
	}
	s.ensureFrontLocale()
	user := s.currentUser()
	if user == nil {
		s.flashSet("error", s.themeT("theme.front.comment_login_required", nil, "请先登录后再发表评论"))
		s.redirect(a.urlFor(s, "login", nil))
		return
	}
	if !s.requireCap("comment") || !s.checkCommentQuota() {
		return
	}
	postID := uint64(s.inputInt("post_id", 0, fromPost))
	parentID := uint64(s.inputInt("parent_id", 0, fromPost))
	content := s.inputText("content", "", 2000, fromPost)
	back := a.urlFor(s, "home", nil)
	candidate := s.inputText("redirect", "", 255, fromPost)
	if safeLocalRedirect(a.basePath(), candidate) {
		back = candidate
	}
	row, err := a.db.Query("posts").Where("id", "=", postID).Where("status", "=", "published").First(s.ctx)
	if err != nil {
		a.logError("comment post lookup failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	post := postFromRow(row)
	if post == nil {
		s.flashSet("error", s.themeT("theme.front.post_not_found", nil, "文章不存在"))
		s.redirect(back)
		return
	}
	if !s.commentWriteAllowed("create", postID, 0) {
		s.audit("comment", "comment.create", "fail", map[string]any{"post_id": postID, "reason": "write_denied"})
		s.flashSet("error", s.themeT("theme.front.comment_closed", nil, "该文章已关闭评论功能"))
		s.redirect(back)
		return
	}
	if content == "" {
		s.flashSet("error", s.themeT("theme.front.comment_empty", nil, "评论内容不能为空"))
		s.redirect(back)
		return
	}
	if parentID > 0 {
		prow, err := a.db.Query("comments").Where("id", "=", parentID).Where("post_id", "=", postID).First(s.ctx)
		if err != nil {
			a.logError("comment parent lookup failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		parent := commentFromRow(prow)
		if parent == nil {
			parentID = 0
		} else if parent.ParentID > 0 {
			parentID = parent.ParentID
		}
	}
	data := map[string]any{"post_id": postID, "user_id": user.ID, "parent_id": parentID, "content": content}
	data = s.commentBeforeSave(data)
	if data != nil {
		if pre := s.app.applyFilterValue(s, "comment_pre_save", data); pre == nil {
			data = nil
		} else if filtered, ok := pre.(map[string]any); ok {
			data = filtered
		} else {
			data = nil
		}
	}
	if data == nil || stringValue(data["content"]) == "" {
		s.flashSet("error", s.themeT("theme.front.comment_blocked", nil, "评论被拦截"))
		s.redirect(back)
		return
	}
	status := "published"
	if s.opt("comment_audit", "0") == "1" {
		status = "pending"
	}
	now := a.now()
	id, err := a.db.Query("comments").Insert(s.ctx, map[string]any{
		"post_id": postID, "user_id": user.ID, "parent_id": parentID, "content": stringValue(data["content"]),
		"status": status, "created_at": now,
	})
	if err != nil {
		a.logError("comment insert failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	s.audit("comment", "comment.create", "success", map[string]any{"comment_id": id, "post_id": postID, "status": status, "content": stringValue(data["content"])})
	if status == "pending" {
		s.flashSet("success", s.themeT("theme.front.comment_pending", nil, "评论已提交，等待审核"))
	} else {
		s.flashSet("success", s.themeT("theme.front.comment_success", nil, "评论发表成功"))
	}
	c := &Comment{ID: uint64(id), PostID: postID, UserID: user.ID, ParentID: parentID, Content: stringValue(data["content"]), Status: status, CreatedAt: now}
	s.redirect(s.commentPostURL(c, "#comment-"+fmtUint(c.ID)))
}

func (a *App) handleCommentUpdate(s *reqState) {
	if s.r.Method != http.MethodPost {
		s.redirect(a.urlFor(s, "home", nil))
		return
	}
	s.ensureFrontLocale()
	user := s.currentUser()
	if user == nil {
		s.flashSet("error", s.themeT("theme.front.comment_login_operate", nil, "请先登录后再操作评论"))
		s.redirect(a.urlFor(s, "login", nil))
		return
	}
	if !s.requireCap("edit_own_comments") || !s.checkCommentQuota() {
		return
	}
	commentID := uint64(s.inputInt("comment_id", 0, fromPost))
	content := s.inputText("content", "", 2000, fromPost)
	row, err := a.db.Query("comments").Where("id", "=", commentID).First(s.ctx)
	if err != nil {
		a.logError("comment lookup failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	comment := commentFromRow(row)
	if comment == nil || comment.Status == "trash" {
		s.flashSet("error", s.themeT("theme.front.comment_not_found", nil, "评论不存在"))
		s.redirect(a.urlFor(s, "home", nil))
		return
	}
	back := s.commentPostURL(comment, "#comment-"+fmtUint(comment.ID))
	if comment.UserID != user.ID {
		s.audit("comment", "comment.update", "fail", map[string]any{"comment_id": commentID, "reason": "not_owner"})
		s.flashSet("error", s.themeT("theme.front.comment_edit_own", nil, "只能修改自己发表的评论"))
		s.redirect(back)
		return
	}
	if !s.commentWriteAllowed("update", comment.PostID, comment.ID) {
		s.audit("comment", "comment.update", "fail", map[string]any{"comment_id": commentID, "reason": "write_denied"})
		s.flashSet("error", s.themeT("theme.front.comment_closed", nil, "该文章已关闭评论功能"))
		s.redirect(back)
		return
	}
	if content == "" {
		s.flashSet("error", s.themeT("theme.front.comment_empty", nil, "评论内容不能为空"))
		s.redirect(back)
		return
	}
	data := map[string]any{"post_id": comment.PostID, "user_id": comment.UserID, "parent_id": comment.ParentID, "content": content}
	data = s.commentBeforeSave(data)
	if data != nil {
		if pre := s.app.applyFilterValue(s, "comment_pre_save", data); pre == nil {
			data = nil
		} else if filtered, ok := pre.(map[string]any); ok {
			data = filtered
		} else {
			data = nil
		}
	}
	if data == nil || stringValue(data["content"]) == "" {
		s.flashSet("error", s.themeT("theme.front.comment_blocked", nil, "评论被拦截"))
		s.redirect(back)
		return
	}
	status := comment.Status
	if s.opt("comment_audit", "0") == "1" {
		status = "pending"
	}
	if _, err := a.db.Query("comments").Where("id", "=", commentID).Update(s.ctx, map[string]any{"content": stringValue(data["content"]), "status": status}); err != nil {
		a.logError("comment update failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	s.audit("comment", "comment.update", "success", map[string]any{"comment_id": commentID, "status": status, "content": stringValue(data["content"])})
	if status == "pending" {
		s.flashSet("success", s.themeT("theme.front.comment_updated_pending", nil, "评论已修改，待审核后显示"))
	} else {
		s.flashSet("success", s.themeT("theme.front.comment_updated", nil, "评论已修改"))
	}
	s.redirect(back)
}

func (a *App) handleCommentDelete(s *reqState) {
	if s.r.Method != http.MethodPost {
		s.redirect(a.urlFor(s, "home", nil))
		return
	}
	s.ensureFrontLocale()
	user := s.currentUser()
	if user == nil {
		s.flashSet("error", s.themeT("theme.front.comment_login_operate", nil, "请先登录后再操作评论"))
		s.redirect(a.urlFor(s, "login", nil))
		return
	}
	if !s.requireCap("delete_own_comments") || !s.checkCommentQuota() {
		return
	}
	commentID := uint64(s.inputInt("comment_id", 0, fromPost))
	row, err := a.db.Query("comments").Where("id", "=", commentID).First(s.ctx)
	if err != nil {
		a.logError("comment lookup failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	comment := commentFromRow(row)
	if comment == nil || comment.Status == "trash" {
		s.flashSet("error", s.themeT("theme.front.comment_not_found", nil, "评论不存在"))
		s.redirect(a.urlFor(s, "home", nil))
		return
	}
	back := s.commentPostURL(comment, "")
	if comment.UserID != user.ID {
		s.audit("comment", "comment.delete", "fail", map[string]any{"comment_id": commentID, "reason": "not_owner"})
		s.flashSet("error", s.themeT("theme.front.comment_delete_own", nil, "只能删除自己发表的评论"))
		s.redirect(back)
		return
	}
	if !s.commentWriteAllowed("delete", comment.PostID, comment.ID) {
		s.audit("comment", "comment.delete", "fail", map[string]any{"comment_id": commentID, "reason": "write_denied"})
		s.flashSet("error", s.themeT("theme.front.comment_closed", nil, "该文章已关闭评论功能"))
		s.redirect(back)
		return
	}
	children, err := a.db.Query("comments").Where("parent_id", "=", commentID).Where("status", "!=", "trash").Count(s.ctx)
	if err != nil {
		a.logError("comment children count failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	if children > 0 {
		s.flashSet("error", s.themeT("theme.front.comment_has_replies", nil, "该评论存在回复，无法删除"))
		s.redirect(back)
		return
	}
	if _, err := a.db.Query("comments").Where("id", "=", commentID).Update(s.ctx, map[string]any{"status": "trash"}); err != nil {
		a.logError("comment delete failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	s.audit("comment", "comment.delete", "success", map[string]any{"comment_id": commentID})
	s.flashSet("success", s.themeT("theme.front.comment_deleted", nil, "评论已删除"))
	s.redirect(back)
}

func (s *reqState) writeJSON(status int, data map[string]any) {
	s.w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if status != http.StatusOK {
		s.w.WriteHeader(status)
	}
	raw, err := json.Marshal(data)
	if err != nil {
		s.app.logError("json response encode failed", err)
		raw = []byte(`{"code":1,"msg":"服务器内部错误"}`)
	}
	_, _ = s.w.Write(raw)
}

func (a *App) handleVerifySend(s *reqState) {
	s.ensureFrontLocale()
	if s.r.Method != http.MethodPost {
		s.w.Header().Set("Allow", "POST")
		s.writeJSON(http.StatusMethodNotAllowed, map[string]any{"code": 405, "msg": "Method Not Allowed"})
		return
	}
	scene := s.inputEnum("scene", verifySceneAllowed, "", fromPost)
	channel := s.inputEnum("channel", verifyChannelAllowed, "", fromPost)
	if scene == "" {
		s.writeJSON(http.StatusOK, map[string]any{"code": 1, "msg": s.themeT("theme.front.verify_param_incomplete", nil, "参数不完整")})
		return
	}
	if !a.rateAllowIP(s.ctx, "verify_send", clientIP(s.r, s.opts), 10) {
		s.writeJSON(http.StatusOK, map[string]any{"code": 1, "msg": s.themeT("theme.front.throttled", nil, "操作过于频繁，请稍后再试")})
		return
	}
	if scene == "profile" && s.currentUser() == nil {
		s.audit("verify", "verify.send", "fail", map[string]any{"scene": scene, "channel": channel, "reason": "login_required"})
		s.writeJSON(http.StatusOK, map[string]any{"code": 1, "msg": s.themeT("theme.front.login_required", nil, "请先登录")})
		return
	}
	target := ""
	if scene == "reset" {
		account := s.inputText("target", "", 128, fromPost)
		if account == "" {
			s.writeJSON(http.StatusOK, map[string]any{"code": 1, "msg": s.themeT("theme.front.verify_param_incomplete", nil, "参数不完整")})
			return
		}
		field := "username"
		if strings.Contains(account, "@") {
			field = "email"
			channel = "email"
		}
		row, err := a.db.Query("users").Where(field, "=", account).First(s.ctx)
		if err != nil {
			a.logError("verify reset lookup failed", err)
		}
		user := userFromRow(row)
		if user != nil {
			if field == "email" {
				target = user.Email
			} else {
				channel, target = s.resetDestination(user, account)
			}
		}
		if target == "" {
			s.audit("verify", "verify.send", "fail", map[string]any{"scene": scene, "account": account, "reason": "target_unavailable"})
			s.writeJSON(http.StatusOK, map[string]any{"code": 0, "msg": s.themeT("theme.front.verify_sent", nil, "验证码已发送")})
			return
		}
	} else {
		if channel == "email" {
			target = s.inputEmail("target", "", fromPost)
		} else {
			target = s.inputPhone("target", "", fromPost)
		}
		if channel == "" || target == "" {
			s.writeJSON(http.StatusOK, map[string]any{"code": 1, "msg": s.themeT("theme.front.verify_param_incomplete", nil, "参数不完整")})
			return
		}
	}
	if s.verifyProvider(channel) == "" {
		s.audit("verify", "verify.send", "fail", map[string]any{"scene": scene, "channel": channel, "target": target, "reason": "channel_unavailable"})
		s.writeJSON(http.StatusOK, map[string]any{"code": 1, "msg": s.themeT("theme.front.verify_channel_off", nil, "该渠道未启用验证码插件")})
		return
	}
	result := a.verifySend(s, scene, target, channel)
	type msgDef struct{ key, fallback string }
	messages := map[string]msgDef{
		"sent":        {"theme.front.verify_sent", "验证码已发送"},
		"throttled":   {"theme.front.throttled", "操作过于频繁，请稍后再试"},
		"retry":       {"theme.front.verify_retry", "发送过于频繁，请 60 秒后重试"},
		"daily_limit": {"theme.front.verify_daily_limit", "每日发送次数已达上限"},
		"channel_off": {"theme.front.verify_channel_off", "该渠道未启用验证码插件"},
		"unavailable": {"theme.front.verify_unavailable", "发送渠道不可用"},
	}
	def, ok := messages[result]
	if !ok {
		def = messages["unavailable"]
	}
	code := 1
	if result == "sent" {
		code = 0
	}
	s.writeJSON(http.StatusOK, map[string]any{"code": code, "msg": s.themeT(def.key, nil, def.fallback)})
}
