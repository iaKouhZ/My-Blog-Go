package app

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 安全响应头必须包含 AGENTS.md §3.11 规定的三项，且不得再输出已废弃的 X-XSS-Protection。
func TestSecurityHeadersOmitDeprecatedXSSProtection(t *testing.T) {
	rec := httptest.NewRecorder()
	s := &reqState{w: rec, r: httptest.NewRequest(http.MethodGet, "/", nil)}
	s.securityHeaders()
	h := rec.Header()
	for key, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "SAMEORIGIN",
		"Referrer-Policy":        "strict-origin-when-cross-origin",
	} {
		if got := h.Get(key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	if _, ok := h["X-Xss-Protection"]; ok {
		t.Fatal("deprecated X-XSS-Protection header must not be emitted")
	}
}

func auditExportTestEntries(n int) []*LogEntry {
	entries := make([]*LogEntry, 0, n)
	for i := 0; i < n; i++ {
		detail := `{"category":"security"}`
		if i == 0 {
			detail = "=SUM(A1:A2)"
		}
		entries = append(entries, &LogEntry{
			ID: uint64(n - i), UserID: 7, Role: "admin", Category: "security", Action: "log.export",
			Result: "success", IP: "127.0.0.1", UA: "test", Detail: detail,
			CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		})
	}
	return entries
}

func parseAuditCSV(t *testing.T, data []byte) [][]string {
	t.Helper()
	if len(data) < 3 || string(data[:3]) != "\xEF\xBB\xBF" {
		t.Fatal("audit CSV must start with UTF-8 BOM")
	}
	records, err := csv.NewReader(strings.NewReader(string(data[3:]))).ReadAll()
	if err != nil {
		t.Fatalf("parse audit CSV: %v", err)
	}
	return records
}

// 超过 5000 条时只导出最近 5000 条，并追加截断提示行；公式注入中和与 BOM 保持不变。
func TestAuditCSVExportTruncation(t *testing.T) {
	headers := []string{"ID", "Time", "User ID", "Role", "Category", "Action", "Result", "IP", "UA", "Detail"}
	notice := "truncated notice: only recent 5000 entries exported"
	data, truncated, err := buildAuditCSV(headers, auditExportTestEntries(auditExportLimit+1), time.UTC, notice)
	if err != nil {
		t.Fatalf("buildAuditCSV: %v", err)
	}
	if !truncated {
		t.Fatal("5001 entries must be reported as truncated")
	}
	records := parseAuditCSV(t, data)
	if len(records) != 1+auditExportLimit+1 {
		t.Fatalf("record count = %d, want %d", len(records), 1+auditExportLimit+1)
	}
	if records[1][0] != fmt.Sprint(auditExportLimit+1) {
		t.Errorf("first exported ID = %s, want newest %d", records[1][0], auditExportLimit+1)
	}
	if records[auditExportLimit][0] != "2" {
		t.Errorf("last exported ID = %s, want 2 (oldest dropped)", records[auditExportLimit][0])
	}
	if got := records[1][9]; got != "'=SUM(A1:A2)" {
		t.Errorf("formula injection not neutralized: %q", got)
	}
	if records[len(records)-1][0] != notice {
		t.Errorf("last row = %q, want truncation notice %q", records[len(records)-1][0], notice)
	}
	for _, rec := range records[1 : len(records)-1] {
		if rec[0] == "1" {
			t.Fatal("row beyond the 5000 limit must not be exported")
		}
	}
}

// 恰好 5000 条时不截断，也不追加提示行。
func TestAuditCSVExportNoTruncationAtLimit(t *testing.T) {
	headers := []string{"ID", "Time", "User ID", "Role", "Category", "Action", "Result", "IP", "UA", "Detail"}
	data, truncated, err := buildAuditCSV(headers, auditExportTestEntries(auditExportLimit), time.UTC, "unused notice")
	if err != nil {
		t.Fatalf("buildAuditCSV: %v", err)
	}
	if truncated {
		t.Fatal("exactly 5000 entries must not be reported as truncated")
	}
	records := parseAuditCSV(t, data)
	if len(records) != 1+auditExportLimit {
		t.Fatalf("record count = %d, want %d", len(records), 1+auditExportLimit)
	}
	if records[len(records)-1][0] == "unused notice" || records[len(records)-1][0] != "1" {
		t.Errorf("unexpected last row %q", records[len(records)-1][0])
	}
}

// 截断响应头仅在截断时输出，其余导出响应头保持不变。
func TestAuditExportHeadersSignalTruncation(t *testing.T) {
	h := http.Header{}
	setAuditExportHeaders(h, "audit-logs-20260102-030405.csv", true)
	if got := h.Get("X-Audit-Export-Truncated"); got != "1" {
		t.Errorf("X-Audit-Export-Truncated = %q, want 1", got)
	}
	if got := h.Get("Content-Type"); got != "text/csv; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := h.Get("Content-Disposition"); got != `attachment; filename="audit-logs-20260102-030405.csv"` {
		t.Errorf("Content-Disposition = %q", got)
	}
	if got := h.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}

	h = http.Header{}
	setAuditExportHeaders(h, "audit-logs-20260102-030405.csv", false)
	if _, ok := h["X-Audit-Export-Truncated"]; ok {
		t.Fatal("X-Audit-Export-Truncated must be absent when export is complete")
	}
}

// 中英文语言包必须是合法 JSON 且包含截断提示文案。
func TestAuditExportTruncationMessageLocalized(t *testing.T) {
	for _, name := range []string{"zh_CN.json", "en_US.json"} {
		path := filepath.Join("..", "..", "web", "themes", "admin-default", "langs", name)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var pack map[string]string
		if err := json.Unmarshal(raw, &pack); err != nil {
			t.Fatalf("%s is not valid JSON: %v", name, err)
		}
		if msg := pack["admin.log.export_truncated"]; msg == "" || !strings.Contains(msg, "%s") {
			t.Errorf("%s missing localized admin.log.export_truncated text: %q", name, msg)
		}
	}
}
