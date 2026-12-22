package app

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"myblog/internal/store"
)

func mustAppLocation(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Skipf("时区数据不可用 %s: %v", name, err)
	}
	return loc
}

func locationOffset(loc *time.Location) int {
	_, offset := time.Now().In(loc).Zone()
	return offset
}

func TestSiteLocationResolution(t *testing.T) {
	if off := locationOffset(siteLocation("Asia/Shanghai")); off != 8*3600 {
		t.Fatalf("Asia/Shanghai 偏移 = %d，期望 28800", off)
	}
	if off := locationOffset(siteLocation("UTC")); off != 0 {
		t.Fatalf("UTC 偏移 = %d，期望 0", off)
	}
	if off := locationOffset(siteLocation("Invalid/Zone")); off != 8*3600 {
		t.Fatalf("非法时区回退偏移 = %d，期望 28800", off)
	}
	if off := locationOffset(siteLocation("  ")); off != 8*3600 {
		t.Fatalf("空白时区回退偏移 = %d，期望 28800", off)
	}
	if off := locationOffset(siteLocation("")); off != 8*3600 {
		t.Fatalf("空字符串回退偏移 = %d，期望 28800", off)
	}
}

func TestApplySiteLocationUpdatesAppClock(t *testing.T) {
	a := &App{}
	loc := a.applySiteLocation("Asia/Shanghai")
	if a.currentLocation() != loc || locationOffset(a.currentLocation()) != 8*3600 {
		t.Fatalf("applySiteLocation 后时区异常: %v", a.currentLocation())
	}
	if _, off := a.now().Zone(); off != 8*3600 {
		t.Fatalf("a.now() 偏移 = %d，期望 28800", off)
	}
	a.applySiteLocation("UTC")
	if a.currentLocation().String() != "UTC" || locationOffset(a.currentLocation()) != 0 {
		t.Fatalf("切换到 UTC 失败: %v", a.currentLocation())
	}
	if _, off := a.now().Zone(); off != 0 {
		t.Fatalf("a.now() 切换后偏移 = %d，期望 0", off)
	}
	a.applySiteLocation("Invalid/Zone")
	if locationOffset(a.currentLocation()) != 8*3600 {
		t.Fatalf("非法时区回退异常: %v", a.currentLocation())
	}
}

func TestNowStringFollowsSiteZoneNotProcessZone(t *testing.T) {
	_, procOff := time.Now().In(time.Local).Zone()
	candidates := []*time.Location{
		time.FixedZone("SITE+13", 13*3600),
		time.FixedZone("SITE-11", -11*3600),
		time.FixedZone("SITE+3", 3*3600),
	}
	var site *time.Location
	for _, candidate := range candidates {
		if _, off := time.Now().In(candidate).Zone(); off != procOff {
			site = candidate
			break
		}
	}
	if site == nil {
		t.Skip("无法构造与进程时区不同的站点时区")
	}
	a := &App{loc: site}
	now := a.now()
	nowStr := a.nowString()
	if now.Location().String() != site.String() {
		t.Fatalf("a.now() 位置 = %s，期望 %s", now.Location(), site)
	}
	if nowStr != now.Format("2006-01-02 15:04:05") {
		t.Fatalf("nowString = %q 与 a.now() 不一致: %q", nowStr, now.Format("2006-01-02 15:04:05"))
	}
	parsed, err := time.ParseInLocation("2006-01-02 15:04:05", nowStr, site)
	if err != nil {
		t.Fatalf("解析 nowString 失败: %v", err)
	}
	if diff := time.Since(parsed); diff < -2*time.Second || diff > 2*time.Second {
		t.Fatalf("nowString 与真实时刻偏差 %v", diff)
	}
	if nowStr == time.Now().Format("2006-01-02 15:04:05") {
		t.Fatal("站点时区与进程时区不一致时 nowString 不应等于进程本地时间")
	}
}

func TestModelRowTimesKeepSiteLocation(t *testing.T) {
	site := mustAppLocation(t, "Asia/Shanghai")
	created := time.Date(2026, 12, 22, 12, 0, 0, 0, site)
	updated := created.Add(2 * time.Hour)

	post := postFromRow(store.Row{"id": int64(1), "created_at": created, "updated_at": updated})
	if post == nil || post.CreatedAt.Location().String() != site.String() || post.CreatedAt.Format("2006-01-02 15:04:05") != "2026-12-22 12:00:00" {
		t.Fatalf("文章创建时间异常: %v", post)
	}
	if post.UpdatedAt.Format("2006-01-02 15:04:05") != "2026-12-22 14:00:00" {
		t.Fatalf("文章更新时间异常: %v", post.UpdatedAt)
	}
	if post.CreatedAt.UTC().Format("2006-01-02 15:04:05") != "2026-12-22 04:00:00" {
		t.Fatalf("文章创建时刻对应 UTC 异常: %v", post.CreatedAt)
	}
	user := userFromRow(store.Row{
		"id": int64(2), "created_at": created, "password_changed_at": created, "locked_until": updated,
	})
	if user == nil || user.CreatedAt.Location().String() != site.String() || user.CreatedAt.Format("2006-01-02 15:04:05") != "2026-12-22 12:00:00" {
		t.Fatalf("用户创建时间异常: %v", user)
	}
	if user.PasswordChangedAt == nil || user.PasswordChangedAt.Format("2006-01-02 15:04:05") != "2026-12-22 12:00:00" {
		t.Fatalf("用户改密时间异常: %v", user.PasswordChangedAt)
	}
	if user.LockedUntil == nil || user.LockedUntil.Format("2006-01-02 15:04:05") != "2026-12-22 14:00:00" {
		t.Fatalf("用户锁定时间异常: %v", user.LockedUntil)
	}
	comment := commentFromRow(store.Row{"id": int64(3), "created_at": created})
	if comment == nil || comment.CreatedAt.Location().String() != site.String() || comment.CreatedAt.Format("2006-01-02 15:04:05") != "2026-12-22 12:00:00" {
		t.Fatalf("评论创建时间异常: %v", comment)
	}
	entry := logFromRow(store.Row{"id": int64(4), "created_at": created})
	if entry == nil || entry.CreatedAt.Location().String() != site.String() || entry.CreatedAt.Format("2006-01-02 15:04:05") != "2026-12-22 12:00:00" {
		t.Fatalf("审计日志时间异常: %v", entry)
	}
}

func TestAuditCSVAndDisplayUseSiteTimezone(t *testing.T) {
	site := mustAppLocation(t, "Asia/Shanghai")
	instant := time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC) // 上海 12:00
	entry := logFromRow(store.Row{
		"id": int64(1), "role": "guest", "category": "auth", "action": "login", "result": "success",
		"created_at": instant.In(site),
	})
	if entry == nil || entry.CreatedAt.Format("2006-01-02 15:04:05") != "2026-12-22 12:00:00" {
		t.Fatalf("日志行时间异常: %v", entry)
	}
	headers := []string{"ID", "TIME", "USER", "ROLE", "CATEGORY", "ACTION", "RESULT", "IP", "UA", "DETAIL"}
	raw, truncated, err := buildAuditCSV(headers, []*LogEntry{entry}, site, "truncated")
	if err != nil || truncated {
		t.Fatalf("buildAuditCSV: truncated=%v err=%v", truncated, err)
	}
	if !bytes.HasPrefix(raw, []byte("\xEF\xBB\xBF")) {
		t.Fatal("CSV 缺少 UTF-8 BOM")
	}
	records, err := csv.NewReader(bytes.NewReader(raw[3:])).ReadAll()
	if err != nil {
		t.Fatalf("解析 CSV 失败: %v", err)
	}
	if len(records) < 2 || len(records[1]) < 2 || records[1][1] != "2026-12-22 12:00:00" {
		t.Fatalf("CSV 时间列偏移: %v", records)
	}
	if strings.Contains(string(raw), "20:00:00") {
		t.Fatal("CSV 出现重复 +8h 偏移")
	}
	if got := formatDateTimeValue(instant, site); got != "2026-12-22 12:00:00" {
		t.Fatalf("formatDateTimeValue(site) = %q", got)
	}
	if got := formatDateTimeValue(instant, time.UTC); got != "2026-12-22 04:00:00" {
		t.Fatalf("formatDateTimeValue(UTC) = %q", got)
	}
	if got := formatDateTimeValue("2026-12-22 12:00:00", site); got != "2026-12-22 12:00:00" {
		t.Fatalf("formatDateTimeValue(string) = %q", got)
	}
	if got := formatDateTimeValue(instant, nil); got != "2026-12-22 04:00:00" {
		t.Fatalf("formatDateTimeValue(nil) = %q", got)
	}
	s := &reqState{app: &App{loc: site}}
	if got := s.formatDate(instant); got != "2026 年 12 月 22 日" {
		t.Fatalf("formatDate(Time) = %q", got)
	}
	if got := s.formatDate("2026-12-22 12:00:00"); got != "2026 年 12 月 22 日" {
		t.Fatalf("formatDate(string) = %q", got)
	}
}
