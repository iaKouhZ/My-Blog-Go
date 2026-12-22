package app

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"net/http"
	"time"

	"myblog/internal/store"
)

var logCategories = []string{"all", "auth", "post", "comment", "user", "setting", "template", "plugin", "verify", "security"}

func (a *App) adminLogQuery(s *reqState) *store.Query {
	q := a.db.Query("logs")
	category := s.inputEnum("category", logCategories, "all", fromGet)
	if category != "all" {
		q.Where("category", "=", category)
	}
	res := s.inputEnum("result", []string{"all", "success", "fail"}, "all", fromGet)
	if res != "all" {
		q.Where("result", "=", res)
	}
	keyword := s.inputText("keyword", "", 64, fromGet)
	if keyword != "" {
		q.LikeAny([]string{"action"}, keyword)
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

func (a *App) adminLogList(s *reqState) {
	if !s.requireCap("view_logs") {
		return
	}
	page := s.inputInt("page", 1, fromGet)
	if page < 1 {
		page = 1
	}
	const perPage = 20
	total, err := a.adminLogQuery(s).Count(s.ctx)
	if err != nil {
		a.logError("audit log count failed", err)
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
	rows, err := a.adminLogQuery(s).OrderBy("id", "DESC").Limit(perPage, (page-1)*perPage).Select(s.ctx)
	if err != nil {
		a.logError("audit log list failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	logs := make([]*LogEntry, 0, len(rows))
	for _, r := range rows {
		logs = append(logs, logFromRow(r))
	}
	category := s.inputEnum("category", logCategories, "all", fromGet)
	s.audit("security", "log.view", "success", map[string]any{"category": category, "page": page})
	from, to := s.filterDateRange(fromGet)
	a.renderAdmin(s, s.adminT("admin.menu.log"), "log_list", map[string]any{
		"logs": logs, "page": page, "totalPages": totalPages, "total": total, "categories": logCategories,
		"fCategory": category, "fResult": s.inputEnum("result", []string{"all", "success", "fail"}, "all", fromGet),
		"fKeyword": s.inputText("keyword", "", 64, fromGet), "fFrom": from, "fTo": to,
	})
}

const auditExportLimit = 5000

// buildAuditCSV 生成带 UTF-8 BOM 的审计日志 CSV。
// entries 按 id 倒序传入；超出 auditExportLimit 时仅保留最近 auditExportLimit 条并追加截断提示行。
func buildAuditCSV(headers []string, entries []*LogEntry, loc *time.Location, truncatedNotice string) ([]byte, bool, error) {
	if loc == nil {
		loc = time.UTC
	}
	truncated := len(entries) > auditExportLimit
	if truncated {
		entries = entries[:auditExportLimit]
	}
	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF")
	writer := csv.NewWriter(&buf)
	writer.UseCRLF = false
	if err := writer.Write(headers); err != nil {
		return nil, false, err
	}
	for _, entry := range entries {
		record := []string{
			fmt.Sprint(entry.ID), entry.CreatedAt.In(loc).Format("2006-01-02 15:04:05"), fmt.Sprint(entry.UserID),
			entry.Role, entry.Category, entry.Action, entry.Result, entry.IP, entry.UA, entry.Detail,
		}
		for i := range record {
			record[i] = csvSafe(record[i])
		}
		if err := writer.Write(record); err != nil {
			return nil, false, err
		}
	}
	if truncated {
		noticeRow := make([]string, len(headers))
		if len(noticeRow) == 0 {
			noticeRow = make([]string, 1)
		}
		noticeRow[0] = csvSafe(truncatedNotice)
		if err := writer.Write(noticeRow); err != nil {
			return nil, false, err
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, false, err
	}
	return buf.Bytes(), truncated, nil
}

// setAuditExportHeaders 统一设置导出响应头；截断时以 X-Audit-Export-Truncated: 1 明确告知调用方。
func setAuditExportHeaders(h http.Header, filename string, truncated bool) {
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	h.Set("Cache-Control", "no-store")
	if truncated {
		h.Set("X-Audit-Export-Truncated", "1")
	}
}

// csvSafe 中和 Excel/WPS 公式注入；所有导出单元格（含数字与 JSON）都经过它。
func csvSafe(value string) string {
	if value != "" {
		switch value[0] {
		case '=', '+', '-', '@', '\t', '\r':
			return "'" + value
		}
	}
	return value
}

func (a *App) adminLogExport(s *reqState) {
	if !s.requireCap("view_logs") {
		return
	}
	if s.r.Method != http.MethodPost {
		a.adminForbidden(s, "export requires POST")
		return
	}
	if !s.confirmCurrentPassword(s.postPassword("current_password", 128)) {
		s.audit("security", "log.export", "fail", map[string]any{"reason": "password_wrong"})
		s.flashSet("error", s.adminT("admin.log.export_pwd_wrong"))
		s.redirect(a.adminURL("log/list"))
		return
	}
	from, to := s.filterDateRange(fromGet)
	category := s.inputEnum("category", logCategories, "all", fromGet)
	s.audit("security", "log.export", "success", map[string]any{"category": category, "from": from, "to": to})
	rows, err := a.adminLogQuery(s).OrderBy("id", "DESC").Limit(auditExportLimit+1, 0).Select(s.ctx)
	if err != nil {
		a.logError("audit log export query failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	entries := make([]*LogEntry, 0, len(rows))
	for _, row := range rows {
		entries = append(entries, logFromRow(row))
	}
	headers := []string{"ID", s.adminT("admin.log.col_time"), s.adminT("admin.log.csv_user_id"), s.adminT("admin.user.col_role"), s.adminT("admin.log.col_category"), s.adminT("admin.log.col_action"), s.adminT("admin.log.col_result"), "IP", "UA", s.adminT("admin.log.col_detail")}
	csvData, truncated, err := buildAuditCSV(headers, entries, a.currentLocation(), s.adminT("admin.log.export_truncated", auditExportLimit))
	if err != nil {
		a.logError("audit csv build failed", err)
		a.writeInternalError(s.w, s.r)
		return
	}
	filename := "audit-logs-" + a.now().Format("20060102-150405") + ".csv"
	setAuditExportHeaders(s.w.Header(), filename, truncated)
	_, _ = s.w.Write(csvData) // #nosec G705 -- CSV 已由 csvSafe 中和公式注入，且以 text/csv 附件下载而非 HTML 渲染
}
