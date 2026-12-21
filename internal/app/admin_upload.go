package app

import (
	"errors"
	"io"
	"net/http"

	"myblog/internal/upload"
)

func (a *App) adminUploadImage(s *reqState) {
	if !s.requireCap("upload") {
		return
	}
	a.saveUploadedImage(s, 2<<20, false)
}

func (a *App) adminUploadAvatar(s *reqState) {
	if !s.requireCap("edit_profile") {
		return
	}
	a.saveUploadedImage(s, 1<<20, true)
}

func (a *App) saveUploadedImage(s *reqState, maxBytes int64, avatar bool) {
	u := s.currentUser()
	if u == nil {
		s.writeJSON(http.StatusOK, map[string]any{"code": 1, "msg": s.adminT("admin.auth.throttled")})
		return
	}
	identity := "user:" + fmtUint(u.ID)
	dailyBucket := "upload_image"
	dailyMax := 100
	if avatar {
		dailyBucket = "upload_avatar"
		dailyMax = 10
	}
	if !a.rateAllowFor(s.ctx, "upload", identity, 10, 60) ||
		!a.rateAllowFor(s.ctx, dailyBucket, identity, dailyMax, 86400) ||
		!a.rateAllowIP(s.ctx, "upload", clientIP(s.r, s.opts), 30) {
		if a.rateAllowFor(s.ctx, "upload_denied", identity, 1, 60) {
			s.audit("security", "upload.throttled", "fail", map[string]any{})
		}
		s.w.Header().Set("Retry-After", "60")
		s.writeJSON(http.StatusTooManyRequests, map[string]any{"code": 1, "msg": s.adminT("admin.auth.throttled")})
		return
	}
	fail := func(msg string, status int) {
		s.writeJSON(status, map[string]any{"code": 1, "msg": msg})
	}
	file, header, err := s.r.FormFile("file")
	if err != nil || header == nil {
		fail(s.adminT("admin.upload.no_file"), http.StatusOK)
		return
	}
	defer file.Close()
	sizeMsg := s.adminT("admin.upload.image_size")
	if avatar {
		sizeMsg = s.adminT("admin.upload.avatar_size")
	}
	if header.Size > maxBytes || header.Size <= 0 {
		fail(sizeMsg, http.StatusOK)
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		a.logError("read uploaded image failed", err)
		fail(s.adminT("admin.upload.no_file"), http.StatusOK)
		return
	}
	if int64(len(data)) > maxBytes || len(data) == 0 {
		fail(sizeMsg, http.StatusOK)
		return
	}
	stored, err := upload.StoreImage(a.cfg.UploadDir, data, upload.Options{MaxBytes: maxBytes, Now: a.now})
	if err != nil {
		switch {
		case errors.Is(err, upload.ErrTooLarge), errors.Is(err, upload.ErrEmpty):
			fail(sizeMsg, http.StatusOK)
		case errors.Is(err, upload.ErrStoreFailed), errors.Is(err, upload.ErrInvalidDir), errors.Is(err, upload.ErrDestinationConflict):
			a.logError("store uploaded image failed", err)
			fail(s.adminT("admin.upload.save_failed"), http.StatusOK)
		default:
			fail(s.adminT("admin.upload.image_invalid"), http.StatusOK)
		}
		return
	}
	if avatar {
		s.audit("user", "upload.avatar", "success", map[string]any{"path": stored.Path})
	} else {
		s.audit("post", "upload.image", "success", map[string]any{"path": stored.Path})
	}
	s.writeJSON(http.StatusOK, map[string]any{"code": 0, "msg": "ok", "data": map[string]any{
		"url": a.basePath() + "/" + stored.Path, "path": stored.Path, "width": stored.Width, "height": stored.Height,
	}})
}
