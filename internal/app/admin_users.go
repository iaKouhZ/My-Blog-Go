package app

import (
	"crypto/rand"
	"errors"
	"math/big"
	"time"

	"github.com/go-sql-driver/mysql"
)

func (a *App) adminRootID(s *reqState) uint64 {
	v, err := a.db.Query("users").Where("role", "=", "admin").OrderBy("id", "ASC").Limit(1, 0).Value(s.ctx, "id")
	if err != nil || v == nil {
		return 0
	}
	return parseUintLoose(toStringValue(v))
}

func parseUintLoose(v string) uint64 {
	var n uint64
	for _, c := range v {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + uint64(c-'0')
	}
	return n
}

func (a *App) activeAdminCount(s *reqState) int64 {
	n, err := a.db.Query("users").Where("role", "=", "admin").Where("status", "=", 1).Where("is_banned", "=", 0).Where("is_deleted", "=", 0).Count(s.ctx)
	if err != nil {
		a.logError("count active admins failed", err)
	}
	return n
}

func (a *App) adminUserList(s *reqState) {
	if !s.requireCap("manage_users") {
		return
	}
	page := s.inputInt("page", 1, fromGet)
	if page < 1 {
		page = 1
	}
	const perPage = 15
	total, err := a.db.Query("users").Count(s.ctx)
	if err != nil {
		a.logError("user count failed", err)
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
	rows, err := a.db.Query("users").OrderBy("id", "ASC").Limit(perPage, (page-1)*perPage).Select(s.ctx)
	if err != nil {
		a.logError("user list failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	users := make([]*User, 0, len(rows))
	for _, r := range rows {
		users = append(users, userFromRow(r))
	}
	a.renderAdmin(s, s.adminT("admin.menu.user"), "user_list", map[string]any{
		"users": users, "page": page, "totalPages": totalPages, "total": total, "rootId": a.adminRootID(s),
	})
}

func (a *App) adminUserEdit(s *reqState) {
	if !s.requireCap("manage_users") {
		return
	}
	id := uint64(s.inputInt("id", 0, fromGet))
	var user *User
	if id > 0 {
		row, err := a.db.Query("users").Where("id", "=", id).First(s.ctx)
		if err != nil {
			a.logError("load user edit failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		user = userFromRow(row)
		if user == nil {
			s.flashSet("error", s.adminT("admin.user.not_found"))
			s.redirect(a.adminURL("user/list"))
			return
		}
	}
	title := s.adminT("admin.user.add")
	form := map[string]any{"id": uint64(0), "username": "", "nickname": "", "email": "", "phone": "", "role": "user", "status": 1}
	if id > 0 {
		title = s.adminT("admin.user.edit_title")
		form = map[string]any{"id": user.ID, "username": user.Username, "nickname": user.Nickname, "email": user.Email, "phone": user.Phone, "role": user.Role, "status": user.Status}
	}
	a.renderAdmin(s, title, "user_edit", map[string]any{
		"user": user, "form": form, "isRoot": user != nil && user.ID == a.adminRootID(s),
	})
}

const passwordAlphabetUpper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
const passwordAlphabetLower = "abcdefghijkmnpqrstuvwxyz"
const passwordAlphabetDigit = "23456789"
const passwordAlphabetSymbol = "!@#$%^&*"

func randomIndex(n int64) (int64, error) {
	v, err := rand.Int(rand.Reader, big.NewInt(n))
	if err != nil {
		return 0, err
	}
	return v.Int64(), nil
}

// generateStrongPassword 生成至少含四类字符的 14 位随机初始口令。
func generateStrongPassword() (string, error) {
	upper := []rune(passwordAlphabetUpper)
	lower := []rune(passwordAlphabetLower)
	digit := []rune(passwordAlphabetDigit)
	symbol := []rune(passwordAlphabetSymbol)
	all := append(append(append(append([]rune{}, upper...), lower...), digit...), symbol...)
	chars := make([]rune, 0, 14)
	for _, group := range [][]rune{upper, lower, digit, symbol} {
		idx, err := randomIndex(int64(len(group)))
		if err != nil {
			return "", err
		}
		chars = append(chars, group[idx])
	}
	for i := 4; i < 14; i++ {
		idx, err := randomIndex(int64(len(all)))
		if err != nil {
			return "", err
		}
		chars = append(chars, all[idx])
	}
	for i := len(chars) - 1; i > 0; i-- {
		j, err := randomIndex(int64(i + 1))
		if err != nil {
			return "", err
		}
		chars[i], chars[j] = chars[j], chars[i]
	}
	return string(chars), nil
}

func (a *App) adminUserSave(s *reqState) {
	if !s.requireCap("manage_users") {
		return
	}
	id := uint64(s.inputInt("id", 0, fromPost))
	nickname := s.inputText("nickname", "", 64, fromPost)
	email := s.inputEmail("email", "", fromPost)
	phone := s.inputPhone("phone", "", fromPost)
	role := s.inputEnum("role", []string{"user", "editor", "admin"}, "user", fromPost)
	status := 0
	if s.inputInt("status", 1, fromPost) == 1 {
		status = 1
	}
	forceChange := s.inputInt("force_change", 0, fromPost) == 1
	newPassword := s.postPassword("new_password", 128)
	if id == 0 {
		a.adminUserCreate(s, nickname, email, phone, role, forceChange)
		return
	}
	a.adminUserUpdate(s, id, nickname, email, phone, role, status, forceChange, newPassword)
}

func (a *App) adminUserCreate(s *reqState, nickname, email, phone, role string, forceChange bool) {
	username := s.inputText("username", "", 32, fromPost)
	if !s.confirmCurrentPassword(s.postPassword("current_password", 128)) {
		s.audit("user", "user.create", "fail", map[string]any{"username": username, "role": role, "reason": "password_confirmation_failed"})
		s.flashSet("error", s.adminT("admin.user.operator_pwd_required"))
		s.redirect(a.adminURL("user/edit"))
		return
	}
	if !usernamePattern.MatchString(username) {
		s.flashSet("error", s.adminT("admin.user.username_format"))
		s.redirect(a.adminURL("user/edit"))
		return
	}
	check := func(field, value string) bool {
		if value == "" {
			return false
		}
		v, err := a.db.Query("users").Where(field, "=", value).Value(s.ctx, "id")
		if err != nil {
			a.logError("user uniqueness check failed", err)
			return true
		}
		return v != nil
	}
	if check("username", username) {
		s.flashSet("error", s.adminT("admin.user.username_taken"))
		s.redirect(a.adminURL("user/edit"))
		return
	}
	if check("email", email) {
		s.flashSet("error", s.adminT("admin.user.email_taken"))
		s.redirect(a.adminURL("user/edit"))
		return
	}
	if check("phone", phone) {
		s.flashSet("error", s.adminT("admin.user.phone_taken"))
		s.redirect(a.adminURL("user/edit"))
		return
	}
	if role == "" {
		role = "user"
	}
	password, err := generateStrongPassword()
	if err != nil {
		a.logError("generated password failed", err)
		s.flashSet("error", s.adminT("admin.user.concurrent_conflict"))
		s.redirect(a.adminURL("user/edit"))
		return
	}
	if code := a.validatePasswordCode(password, username); code != "" {
		s.flashSet("error", s.adminT("admin.user.gen_pwd_error", s.adminT("admin.auth."+code)))
		s.redirect(a.adminURL("user/edit"))
		return
	}
	hash, err := hashPassword(password)
	if err != nil {
		a.logError("hash generated password failed", err)
		s.flashSet("error", s.adminT("admin.user.concurrent_conflict"))
		s.redirect(a.adminURL("user/edit"))
		return
	}
	if nickname == "" {
		nickname = username
	}
	now := a.now()
	changedAt := now
	if forceChange {
		changedAt = time.Date(2000, 1, 1, 0, 0, 0, 0, a.loc)
	}
	data := map[string]any{
		"username": username, "nickname": nickname, "password": hash, "email": normalizeEmailValue(email),
		"phone": phone, "avatar": "", "role": role, "status": 1, "is_banned": 0, "is_deleted": 0,
		"password_changed_at": changedAt, "login_fail": 0, "locked_until": nil, "created_at": now,
	}
	newID, err := a.writeUser(s.ctx, s.currentUser(), true, 0, data)
	if err != nil {
		s.audit("user", "user.create", "fail", map[string]any{"username": username, "reason": conflictField(err)})
		var c *userConflictError
		var me *mysql.MySQLError
		if !errors.As(err, &c) && !(errors.As(err, &me) && me.Number == 1062) {
			a.logError("admin create user failed", err)
		}
		s.flashSet("error", s.adminT("admin.user.concurrent_conflict"))
		s.redirect(a.adminURL("user/edit"))
		return
	}
	s.audit("user", "user.create", "success", map[string]any{"user_id": newID, "username": username, "role": role})
	s.flashSet("success", s.adminT("admin.user.created_with_pwd", password))
	s.redirect(a.adminURL("user/list"))
}

// userUpdateSensitiveChange 判断更新是否触及口令、联系方式、角色、状态或强制改密等需操作者重验当前密码的字段。
func userUpdateSensitiveChange(user *User, email, phone, role string, status int, forceChange bool, newPassword string) bool {
	return newPassword != "" || email != user.Email || phone != user.Phone ||
		role != user.Role || status != user.Status || forceChange
}

func (a *App) adminUserUpdate(s *reqState, id uint64, nickname, email, phone, role string, status int, forceChange bool, newPassword string) {
	editURL := a.adminURL("user/edit&id=" + fmtUint(id))
	row, err := a.db.Query("users").Where("id", "=", id).First(s.ctx)
	if err != nil {
		a.logError("admin update load user failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	user := userFromRow(row)
	if user == nil {
		s.flashSet("error", s.adminT("admin.user.not_found"))
		s.redirect(a.adminURL("user/list"))
		return
	}
	operator := s.currentUser()
	if operator == nil {
		s.redirect(a.urlFor(s, "login", nil))
		return
	}
	isSelf := user.ID == operator.ID
	sensitive := userUpdateSensitiveChange(user, email, phone, role, status, forceChange, newPassword)
	if sensitive {
		if !s.confirmCurrentPassword(s.postPassword("current_password", 128)) {
			s.audit("user", "user.update", "fail", map[string]any{"target_user_id": id, "reason": "password_confirmation_failed"})
			s.flashSet("error", s.adminT("admin.user.operator_pwd_required"))
			s.redirect(editURL)
			return
		}
	}
	if isSelf && (status != 1 || role != "admin") {
		s.flashSet("error", s.adminT("admin.user.self_protect"))
		s.redirect(editURL)
		return
	}
	rootID := a.adminRootID(s)
	if id == rootID && (role != "admin" || status != 1) {
		s.flashSet("error", s.adminT("admin.user.root_protect"))
		s.redirect(editURL)
		return
	}
	if user.Role == "admin" && (role != "admin" || status != 1) && a.activeAdminCount(s) <= 1 {
		s.flashSet("error", s.adminT("admin.user.last_admin"))
		s.redirect(editURL)
		return
	}
	if email != "" && email != user.Email {
		if v, err := a.db.Query("users").Where("email", "=", email).Where("id", "!=", id).Value(s.ctx, "id"); err == nil && v != nil {
			s.flashSet("error", s.adminT("admin.user.email_taken"))
			s.redirect(editURL)
			return
		}
	}
	if phone != "" && phone != user.Phone {
		if v, err := a.db.Query("users").Where("phone", "=", phone).Where("id", "!=", id).Value(s.ctx, "id"); err == nil && v != nil {
			s.flashSet("error", s.adminT("admin.user.phone_taken"))
			s.redirect(editURL)
			return
		}
	}
	if nickname == "" {
		nickname = user.Nickname
	}
	update := map[string]any{"nickname": nickname, "email": normalizeEmailValue(email), "phone": phone, "role": role, "status": status}
	now := a.now()
	expired := time.Date(2000, 1, 1, 0, 0, 0, 0, a.loc)
	if newPassword != "" {
		code := a.validatePasswordCode(newPassword, user.Username)
		if code != "" {
			s.audit("user", "user.update", "fail", map[string]any{"target_user_id": id, "reason": code})
			s.flashSet("error", s.adminT("admin.auth."+code))
			s.redirect(editURL)
			return
		}
		hash, herr := hashPassword(newPassword)
		if herr != nil {
			a.logError("admin reset hash failed", herr)
			a.writeInternalError(s.w, s.r)
			return
		}
		update["password"] = hash
		if forceChange {
			update["password_changed_at"] = expired
		} else {
			update["password_changed_at"] = now
		}
	} else if forceChange {
		update["password_changed_at"] = expired
	}
	if _, err := a.writeUser(s.ctx, operator, true, id, update); err != nil {
		reason := conflictField(err)
		var c *userConflictError
		var me *mysql.MySQLError
		if !errors.As(err, &c) && !(errors.As(err, &me) && me.Number == 1062) {
			a.logError("admin update user failed", err)
		}
		s.audit("user", "user.update", "fail", map[string]any{"target_user_id": id, "reason": reason})
		s.flashSet("error", s.adminT("admin.user.concurrent_conflict"))
		s.redirect(editURL)
		return
	}
	s.audit("user", "user.update", "success", map[string]any{"target_user_id": id, "role": role, "status": status})
	if role != user.Role {
		s.audit("user", "user.role_change", "success", map[string]any{"target_user_id": id, "from": user.Role, "to": role})
	}
	if newPassword != "" {
		s.audit("user", "user.password_reset", "success", map[string]any{"target_user_id": id})
		s.flashSet("success", s.adminT("admin.user.saved_pwd_reset"))
	} else {
		s.flashSet("success", s.adminT("admin.user.saved"))
	}
	s.redirect(a.adminURL("user/list"))
}

func (a *App) adminUserUnlock(s *reqState) {
	if !s.requireCap("manage_users") {
		return
	}
	id := uint64(s.inputInt("id", 0, fromPost))
	if id > 0 {
		if _, err := a.db.Query("users").Where("id", "=", id).Update(s.ctx, map[string]any{"locked_until": nil, "login_fail": 0}); err != nil {
			a.logError("unlock user failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		s.audit("user", "user.unlock", "success", map[string]any{"target_user_id": id})
		s.flashSet("success", s.adminT("admin.user.unlocked"))
	}
	s.redirect(a.adminReturnURL(s, "user/list"))
}

func (a *App) adminTargetUser(s *reqState) *User {
	id := uint64(s.inputInt("id", 0, fromPost))
	if id == 0 {
		return nil
	}
	row, err := a.db.Query("users").Where("id", "=", id).First(s.ctx)
	if err != nil {
		a.logError("load target user failed", err)
		return nil
	}
	return userFromRow(row)
}

func (a *App) adminUserBan(s *reqState) {
	if !s.requireCap("manage_users") {
		return
	}
	listURL := a.adminReturnURL(s, "user/list")
	if !s.confirmCurrentPassword(s.postPassword("current_password", 128)) {
		s.audit("user", "user.ban", "fail", map[string]any{"reason": "password_confirmation_failed"})
		s.flashSet("error", s.adminT("admin.user.operator_pwd_required"))
		s.redirect(listURL)
		return
	}
	user := a.adminTargetUser(s)
	if user == nil {
		s.flashSet("error", s.adminT("admin.user.not_found"))
		s.redirect(listURL)
		return
	}
	me := s.currentUser()
	if me != nil && user.ID == me.ID {
		s.flashSet("error", s.adminT("admin.user.self_ban"))
		s.redirect(listURL)
		return
	}
	if user.ID == a.adminRootID(s) {
		s.flashSet("error", s.adminT("admin.user.root_ban"))
		s.redirect(listURL)
		return
	}
	if user.Role == "admin" && a.activeAdminCount(s) <= 1 {
		s.flashSet("error", s.adminT("admin.user.last_admin_avail"))
		s.redirect(listURL)
		return
	}
	if _, err := a.db.Query("users").Where("id", "=", user.ID).Update(s.ctx, map[string]any{"is_banned": 1}); err != nil {
		a.logError("ban user failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	s.audit("user", "user.ban", "success", map[string]any{"target_user_id": user.ID})
	s.flashSet("success", s.adminT("admin.user.banned"))
	s.redirect(listURL)
}

func (a *App) adminUserUnban(s *reqState) {
	if !s.requireCap("manage_users") {
		return
	}
	id := uint64(s.inputInt("id", 0, fromPost))
	if id > 0 {
		if _, err := a.db.Query("users").Where("id", "=", id).Update(s.ctx, map[string]any{"is_banned": 0}); err != nil {
			a.logError("unban user failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		s.audit("user", "user.unban", "success", map[string]any{"target_user_id": id})
		s.flashSet("success", s.adminT("admin.user.unbanned"))
	}
	s.redirect(a.adminReturnURL(s, "user/list"))
}

func (a *App) adminUserDeregister(s *reqState) {
	if !s.requireCap("manage_users") {
		return
	}
	listURL := a.adminReturnURL(s, "user/list")
	if !s.confirmCurrentPassword(s.postPassword("current_password", 128)) {
		s.audit("user", "user.deregister", "fail", map[string]any{"reason": "password_confirmation_failed"})
		s.flashSet("error", s.adminT("admin.user.operator_pwd_required"))
		s.redirect(listURL)
		return
	}
	user := a.adminTargetUser(s)
	if user == nil {
		s.flashSet("error", s.adminT("admin.user.not_found"))
		s.redirect(listURL)
		return
	}
	me := s.currentUser()
	if me != nil && user.ID == me.ID {
		s.flashSet("error", s.adminT("admin.user.self_deregister"))
		s.redirect(listURL)
		return
	}
	if user.ID == a.adminRootID(s) {
		s.flashSet("error", s.adminT("admin.user.root_deregister"))
		s.redirect(listURL)
		return
	}
	if user.Role == "admin" && a.activeAdminCount(s) <= 1 {
		s.flashSet("error", s.adminT("admin.user.last_admin_avail"))
		s.redirect(listURL)
		return
	}
	if _, err := a.db.Query("users").Where("id", "=", user.ID).Update(s.ctx, map[string]any{"is_deleted": 1}); err != nil {
		a.logError("deregister user failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	s.audit("user", "user.deregister", "success", map[string]any{"target_user_id": user.ID})
	s.flashSet("success", s.adminT("admin.user.deregistered"))
	s.redirect(listURL)
}

func (a *App) adminUserRestore(s *reqState) {
	if !s.requireCap("manage_users") {
		return
	}
	id := uint64(s.inputInt("id", 0, fromPost))
	if id > 0 {
		if _, err := a.db.Query("users").Where("id", "=", id).Update(s.ctx, map[string]any{"is_deleted": 0}); err != nil {
			a.logError("restore user failed", err)
			a.writeInternalError(s.w, s.r)
			return
		}
		s.audit("user", "user.restore", "success", map[string]any{"target_user_id": id})
		s.flashSet("success", s.adminT("admin.user.restored"))
	}
	s.redirect(a.adminReturnURL(s, "user/list"))
}
