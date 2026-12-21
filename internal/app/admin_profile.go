package app

import (
	"errors"
	"strings"
)

func (a *App) adminProfile(s *reqState) {
	if !s.requireCap("edit_profile") {
		return
	}
	u := s.currentUser()
	a.renderAdmin(s, s.adminT("admin.menu.profile"), "profile", map[string]any{"user": u, "emailEnabled": s.verifyProvider("email") != "", "smsEnabled": s.verifyProvider("sms") != ""})
}

func (a *App) adminProfileSave(s *reqState) {
	if !s.requireCap("edit_profile") {
		return
	}
	u := s.currentUser()
	if u == nil {
		s.redirect(a.urlFor(s, "login", nil))
		return
	}
	nickname := s.inputText("nickname", "", 64, fromPost)
	signature := s.inputText("signature", "", 100, fromPost)
	email := s.inputEmail("email", "", fromPost)
	phone := s.inputPhone("phone", "", fromPost)
	avatar := s.inputText("avatar", "", 255, fromPost)
	password := s.postPassword("password", 128)
	if avatar != "" && (strings.Contains(avatar, "..") || !uploadImagePathPattern.MatchString(avatar)) {
		s.flashSet("error", s.adminT("admin.profile.avatar_invalid"))
		s.redirect(a.adminURL("profile"))
		return
	}
	contactChanged := email != u.Email || phone != u.Phone
	if contactChanged {
		if !s.confirmCurrentPassword(password) {
			s.audit("user", "profile.update", "fail", map[string]any{"reason": "password_wrong"})
			s.flashSet("error", s.adminT("admin.profile.pwd_required"))
			s.redirect(a.adminURL("profile"))
			return
		}
		if email != "" && email != u.Email {
			if existing, err := a.db.Query("users").Where("email", "=", email).Where("id", "!=", u.ID).Value(s.ctx, "id"); err == nil && existing != nil {
				s.flashSet("error", s.adminT("admin.user.email_taken"))
				s.redirect(a.adminURL("profile"))
				return
			}
			if s.verifyProvider("email") != "" {
				if !a.verifyConsume(s, "profile", email, s.inputText("email_code", "", 7, fromPost), "email") {
					s.audit("user", "profile.update", "fail", map[string]any{"reason": "email_code_wrong"})
					s.flashSet("error", s.adminT("admin.profile.email_code_wrong"))
					s.redirect(a.adminURL("profile"))
					return
				}
			}
		}
		if phone != "" && phone != u.Phone {
			if existing, err := a.db.Query("users").Where("phone", "=", phone).Where("id", "!=", u.ID).Value(s.ctx, "id"); err == nil && existing != nil {
				s.flashSet("error", s.adminT("admin.profile.phone_taken"))
				s.redirect(a.adminURL("profile"))
				return
			}
			if s.verifyProvider("sms") != "" {
				if !a.verifyConsume(s, "profile", phone, s.inputText("sms_code", "", 7, fromPost), "sms") {
					s.audit("user", "profile.update", "fail", map[string]any{"reason": "sms_code_wrong"})
					s.flashSet("error", s.adminT("admin.profile.sms_code_wrong"))
					s.redirect(a.adminURL("profile"))
					return
				}
			}
		}
	}
	if nickname == "" {
		nickname = u.Nickname
	}
	data := map[string]any{"nickname": nickname, "signature": signature, "email": normalizeEmailValue(email), "phone": phone, "avatar": avatar}
	if _, err := a.writeUser(s.ctx, u, false, u.ID, data); err != nil {
		var c *userConflictError
		if errors.As(err, &c) {
			s.audit("user", "profile.update", "fail", map[string]any{"reason": c.Field})
			s.flashSet("error", s.adminT("admin.user.concurrent_conflict"))
		} else {
			a.logError("profile update failed", err)
			s.flashSet("error", s.adminT("admin.user.concurrent_conflict"))
		}
		s.redirect(a.adminURL("profile"))
		return
	}
	chg := 0
	if contactChanged {
		chg = 1
	}
	s.audit("user", "profile.update", "success", map[string]any{"contact_changed": chg})
	s.flashSet("success", s.adminT("admin.profile.saved"))
	s.redirect(a.adminURL("profile"))
}

func (a *App) adminProfilePassword(s *reqState) {
	if !s.requireCap("edit_profile") {
		return
	}
	a.renderAdmin(s, s.adminT("admin.profile.change_pwd_card"), "profile_password", map[string]any{"expired": s.sess.PwdExpired})
}

func (a *App) adminProfilePasswordSave(s *reqState) {
	if !s.requireCap("edit_profile") {
		return
	}
	u := s.currentUser()
	if u == nil {
		s.redirect(a.urlFor(s, "login", nil))
		return
	}
	oldPassword := s.postPassword("old_password", 128)
	newPassword := s.postPassword("new_password", 128)
	confirm := s.postPassword("confirm_password", 128)
	wasExpired := s.sess.PwdExpired
	if newPassword != confirm {
		s.flashSet("error", s.adminT("admin.profile.pwd_mismatch"))
		s.redirect(a.adminURL("profile/password"))
		return
	}
	result := s.changePassword(u.ID, &oldPassword, newPassword)
	if !result.OK {
		s.flashSet("error", s.adminT("admin.auth."+result.Code, result.Args...))
		s.redirect(a.adminURL("profile/password"))
		return
	}
	if wasExpired {
		s.audit("auth", "password.expired_change", "success", map[string]any{"user_id": u.ID})
	}
	s.flashSet("success", s.adminT("admin.profile.pwd_changed"))
	s.redirect(a.adminURL("profile"))
}
