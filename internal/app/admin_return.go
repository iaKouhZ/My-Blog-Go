package app

import (
	"regexp"
)

// adminReturnPages 是允许作为后台操作返回地址的已知后台列表页集合。
var adminReturnPages = map[string]bool{
	"post/list":        true,
	"comment/list":     true,
	"user/list":        true,
	"category/list":    true,
	"theme/list":       true,
	"plugin/list":      true,
	"log/list":         true,
	"setting/nav":      true,
	"setting/site":     true,
	"setting/security": true,
}

// adminReturnPattern 只接受相对 admin action（可带 ?query）形式，禁止协议、首尾斜杠、反斜杠、
// 空白与换行，查询串仅允许安全字符；中文等过滤值由模板 urlquery 编码为 %XX 后仍可携带。
var adminReturnPattern = regexp.MustCompile(`^([a-z]+(?:/[a-z_]+)?)(?:\?([A-Za-z0-9_.~%+=&-]*))?$`)

const adminReturnMaxBytes = 512

func parseAdminReturn(raw string) (string, string, bool) {
	if raw == "" || len(raw) > adminReturnMaxBytes {
		return "", "", false
	}
	m := adminReturnPattern.FindStringSubmatch(raw)
	if m == nil || !adminReturnPages[m[1]] {
		return "", "", false
	}
	return m[1], m[2], true
}

// adminReturnURL 读取 POST 中的 return 并生成安全的后台返回地址；缺失或非法时回退到旧默认目标。
func (a *App) adminReturnURL(s *reqState, fallback string) string {
	raw, ok := s.rawInput("return", fromPost)
	if !ok {
		return a.adminURL(fallback)
	}
	action, query, valid := parseAdminReturn(raw)
	if !valid {
		return a.adminURL(fallback)
	}
	if query == "" {
		return a.adminURL(action)
	}
	return a.adminURL(action + "?" + query)
}
