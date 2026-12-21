package lua

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

var (
	slugRegexp         = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	versionRegexp      = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]{1,24})?$`)
	hookNameRegexp     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	optionKeyRegexp    = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	translateKeyRegexp = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
)

// l2AllowedHookList 是 L2 插件可声明的钩子白名单，按类别列出。
//
// 安全敏感钩子（验证码发送/核验、认证流程、路由接管、角色与权限、任意 SQL、文件写、
// 后台页面注入等）只允许 L1，因此不在本列表内；清单或 blog.on 声明即拒绝。
var l2AllowedHookList = []string{
	// 拦截型（应配合 hook.FailClose 注册到总线）
	"comment_pre_save",
	"post_pre_save",
	"comment_write_allowed",
	"comment_before_save",
	// 展示型（应配合 hook.FailOpen 注册到总线）
	"front_head",
	"front_footer",
	"post_content",
	"comment_area_state",
	// 内容生命周期动作（只读上下文，无写库能力）
	"post_saved",
	"post_deleted",
}

var l2AllowedHooks = func() map[string]struct{} {
	m := make(map[string]struct{}, len(l2AllowedHookList))
	for _, h := range l2AllowedHookList {
		m[h] = struct{}{}
	}
	return m
}()

// AllowedHooks 返回 L2 插件允许声明的钩子名列表副本（按字典序排序）。
// 该白名单是固定的；安全敏感钩子永远不允许 L2 声明。
func AllowedHooks() []string {
	out := append([]string(nil), l2AllowedHookList...)
	sort.Strings(out)
	return out
}

// Manifest 对应插件目录中的 plugin.json。
//
// L2 只允许 slug、版本、钩子清单、可选元信息与 default_options；capabilities 只能缺省
// 或为空数组，任何能力声明都会被拒绝（L2 的宿主 API 已是固定白名单，无需也不得扩权）。
type Manifest struct {
	Slug           string            `json:"slug"`
	Name           string            `json:"name,omitempty"`
	Version        string            `json:"version"`
	Description    string            `json:"description,omitempty"`
	Hooks          []string          `json:"hooks"`
	Capabilities   []string          `json:"capabilities,omitempty"`
	DefaultOptions map[string]string `json:"default_options,omitempty"`
}

// Validate 校验清单字段；错误为 *Error（Code=CodeManifest，errors.Is(err, ErrInvalidManifest)）。
func (m Manifest) Validate() error {
	if !slugRegexp.MatchString(m.Slug) {
		return newErr(CodeManifest, "", "", "slug 必须匹配 ^[a-z0-9-]{1,64}$", nil)
	}
	if len(m.Version) == 0 || len(m.Version) > 32 || !versionRegexp.MatchString(m.Version) {
		return newErr(CodeManifest, m.Slug, "", "version 必须为不超过 32 字节的语义化版本号", nil)
	}
	if !utf8.ValidString(m.Name) || len(m.Name) > maxNameBytes {
		return newErr(CodeManifest, m.Slug, "", "name 非法或过长", nil)
	}
	if !utf8.ValidString(m.Description) || len(m.Description) > maxDescriptionBytes {
		return newErr(CodeManifest, m.Slug, "", "description 非法或过长", nil)
	}
	if len(m.Hooks) == 0 || len(m.Hooks) > maxHooksPerPlugin {
		return newErr(CodeManifest, m.Slug, "", "hooks 必须声明 1–16 个钩子", nil)
	}
	seenHooks := make(map[string]struct{}, len(m.Hooks))
	for _, h := range m.Hooks {
		if _, ok := l2AllowedHooks[h]; !ok || !hookNameRegexp.MatchString(h) {
			return newErr(CodeManifest, m.Slug, "", "hooks 包含 L2 未授权的钩子名", nil)
		}
		if _, dup := seenHooks[h]; dup {
			return newErr(CodeManifest, m.Slug, "", "hooks 不能重复声明同一钩子", nil)
		}
		seenHooks[h] = struct{}{}
	}
	if len(m.Capabilities) != 0 {
		return newErr(CodeManifest, m.Slug, "", "L2 插件不支持 capabilities 能力声明", nil)
	}
	if len(m.DefaultOptions) > maxDefaultOptions {
		return newErr(CodeManifest, m.Slug, "", "default_options 条目过多", nil)
	}
	for key, value := range m.DefaultOptions {
		if !optionKeyRegexp.MatchString(key) {
			return newErr(CodeManifest, m.Slug, "", "default_options 含非法选项键", nil)
		}
		if !utf8.ValidString(value) || len(value) > MaxOptionValueBytes {
			return newErr(CodeManifest, m.Slug, "", "default_options 含非法或过长的选项值", nil)
		}
	}
	return nil
}

func (m Manifest) clone() Manifest {
	out := m
	out.Hooks = append([]string(nil), m.Hooks...)
	if m.Capabilities != nil {
		out.Capabilities = append([]string(nil), m.Capabilities...)
	}
	if m.DefaultOptions != nil {
		out.DefaultOptions = make(map[string]string, len(m.DefaultOptions))
		for k, v := range m.DefaultOptions {
			out.DefaultOptions[k] = v
		}
	}
	return out
}

func (m Manifest) hookSet() map[string]struct{} {
	set := make(map[string]struct{}, len(m.Hooks))
	for _, h := range m.Hooks {
		set[h] = struct{}{}
	}
	return set
}

// safeHookName 返回可安全写入错误/日志的钩子名；不合法的名字返回空字符串。
func safeHookName(hook string) string {
	if hookNameRegexp.MatchString(hook) {
		return hook
	}
	return ""
}

// readRegularFile 只读取指定目录下的普通文件并限制大小，拒绝符号链接、目录与设备文件。
// 通过 os.Root 把访问限制在插件目录内，避免路径逃逸与 Lstat 后的符号链接替换。
func readRegularFile(dir, name string, maxBytes int64) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s 不是普通文件", name)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%s 超过大小上限", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(f, maxBytes+1))
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s 超过大小上限", name)
	}
	return data, nil
}

func loadManifest(dir string) (Manifest, *Error) {
	var m Manifest
	if strings.TrimSpace(dir) == "" {
		return m, newErr(CodeManifest, "", "", "插件目录为空", nil)
	}
	data, err := readRegularFile(dir, "plugin.json", MaxManifestBytes)
	if err != nil {
		return m, newErr(CodeManifest, "", "", "无法读取 plugin.json", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, newErr(CodeManifest, "", "", "plugin.json 格式无效", err)
	}
	// 严格拒绝尾随的第二个 JSON 值，避免不同解析器对同一清单产生不同理解。
	trailer := dec.Decode(&struct{}{})
	if !errors.Is(trailer, io.EOF) {
		return Manifest{}, newErr(CodeManifest, "", "", "plugin.json 含多余内容", trailer)
	}
	if err := m.Validate(); err != nil {
		var me *Error
		if errors.As(err, &me) {
			return Manifest{}, me
		}
		return Manifest{}, newErr(CodeManifest, "", "", "plugin.json 校验失败", err)
	}
	return m, nil
}
