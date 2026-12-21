package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"myblog/internal/lua"
	"myblog/internal/wasm"
)

type wasmGrantRecord struct {
	Digest string     `json:"digest"`
	Grant  wasm.Grant `json:"grant"`
	Slug   string     `json:"slug,omitempty"`
}

// wasmAppHost 实现 internal/wasm.Host；Lua 与 Wasm 的日志和 plugin_data 命名空间规则一致。
type wasmAppHost struct{ app *App }

func (h *wasmAppHost) Log(ctx context.Context, slug, action, result, detail string) error {
	return (&luaHost{app: h.app}).Log(ctx, lua.LogEntry{Slug: slug, Action: action, Result: result, Detail: detail})
}

func (h *wasmAppHost) StorageGet(ctx context.Context, slug, key string) (string, bool, error) {
	return (&luaHost{app: h.app}).OptionGet(ctx, slug, key)
}

func (h *wasmAppHost) StorageSet(ctx context.Context, slug, key, value string) error {
	return (&luaHost{app: h.app}).OptionSet(ctx, slug, key, value)
}

func (h *wasmAppHost) RenderData(ctx context.Context, name string) (string, bool) {
	return (&luaHost{app: h.app}).RenderData(ctx, name)
}

type wasmGrantInfo struct {
	Valid    bool
	Digest   string
	Token    string
	Declared wasm.Grant
	Selected wasm.Grant
	Approved bool
}

var allowedWasmHooks = map[string]bool{
	"front_head": true, "front_footer": true, "front_sidebar": true, "post_content": true,
	"comment_area_state": true, "comment_write_allowed": true, "comment_before_save": true, "comment_pre_save": true,
	"post_pre_save": true, "post_saved": true, "post_deleted": true,
}

func (a *App) wasmGrantKey(slug string) string {
	key := "wasm_grants_" + slug
	if len(key) <= 64 {
		return key
	}
	// options.option_key 最长 64 字节；长 slug 使用稳定哈希，原 slug 由授权记录保留。
	sum := sha256.Sum256([]byte(slug))
	return "wasm_grants_" + hex.EncodeToString(sum[:])[:40]
}

func (a *App) readWasmManifest(slug string) (wasm.Manifest, string, error) {
	if !pluginSlugPattern.MatchString(slug) {
		return wasm.Manifest{}, "", errors.New("invalid slug")
	}
	root, err := os.OpenRoot(filepath.Join(a.cfg.PluginDir, slug))
	if err != nil {
		return wasm.Manifest{}, "", errors.New("manifest missing")
	}
	defer root.Close()
	info, err := root.Lstat("plugin.json")
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 65536 {
		return wasm.Manifest{}, "", errors.New("manifest missing")
	}
	raw, err := root.ReadFile("plugin.json")
	if err != nil {
		return wasm.Manifest{}, "", err
	}
	m, digest, err := wasm.ParseManifest(raw)
	if err != nil {
		return wasm.Manifest{}, "", err
	}
	if m.Slug != slug {
		return wasm.Manifest{}, "", errors.New("manifest slug does not match plugin directory")
	}
	return m, digest, nil
}

func tailBool(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func (s *reqState) wasmGrantToken(slug string, m wasm.Manifest, digest string) string {
	message := "wasm-grant\x00" + slug + "\x00" + digest + "\x00" +
		hostJSON(m.Capabilities.HTTPFetch) + "\x00" + hostJSON(m.Capabilities.ExtMedia) + "\x00" + tailBool(m.Capabilities.Storage) + "\x00" + tailBool(m.Capabilities.Clock)
	return hmacHex(s.imgApprovalSecret(), message)
}

func (s *reqState) wasmInfo(slug string) wasmGrantInfo {
	m, digest, err := s.app.readWasmManifest(slug)
	if err != nil {
		return wasmGrantInfo{}
	}
	declared := wasm.Grant{Storage: m.Capabilities.Storage, Clock: m.Capabilities.Clock, HTTPFetch: append([]string(nil), m.Capabilities.HTTPFetch...), ExtMedia: append([]string(nil), m.Capabilities.ExtMedia...)}
	info := wasmGrantInfo{Valid: true, Digest: digest, Declared: declared}
	// 未批准时默认预填当前清单声明的全部能力；只有通过 NormalizeGrant/ValidateGrant 的集合才进入表单上下文。
	if normalized, nerr := wasm.NormalizeGrant(m, declared); nerr == nil {
		info.Declared = normalized
		info.Selected = normalized
	}
	info.Token = s.wasmGrantToken(slug, m, digest)
	raw := s.opt(s.app.wasmGrantKey(slug), "")
	if raw != "" {
		var stored wasmGrantRecord
		if json.Unmarshal([]byte(raw), &stored) == nil && stored.Digest == digest {
			if normalized, nerr := wasm.NormalizeGrant(m, stored.Grant); nerr == nil {
				info.Approved = true
				info.Selected = normalized
			}
		}
	}
	return info
}

func nonEmptyHostParts(text string) []string {
	out := []string{}
	for _, part := range splitHostText(text) {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (s *reqState) validateWasmGrant(slug, token string, storage, clock bool, httpText, extText string) (wasm.Grant, bool) {
	m, digest, err := s.app.readWasmManifest(slug)
	if err != nil || len(token) != 64 {
		return wasm.Grant{}, false
	}
	expected := s.wasmGrantToken(slug, m, digest)
	if !subtleCompare(expected, token) {
		return wasm.Grant{}, false
	}
	grant, err := wasm.NormalizeGrant(m, wasm.Grant{Storage: storage, Clock: clock, HTTPFetch: nonEmptyHostParts(httpText), ExtMedia: nonEmptyHostParts(extText)})
	if err != nil {
		return wasm.Grant{}, false
	}
	return grant, true
}

func (s *reqState) saveWasmGrant(slug, token string, storage, clock bool, httpText, extText string) bool {
	sum := sha256.Sum256([]byte("wasm-grant\x00" + slug))
	lock := "wasm_grant_" + hex.EncodeToString(sum[:])[:40]
	ok := false
	err := s.app.db.WithLock(s.ctx, lock, 5, func() error {
		grant, valid := s.validateWasmGrant(slug, token, storage, clock, httpText, extText)
		if !valid {
			return nil
		}
		_, digest, err := s.app.readWasmManifest(slug)
		if err != nil {
			return nil
		}
		record := wasmGrantRecord{Digest: digest, Grant: grant, Slug: slug}
		encoded, err := json.Marshal(record)
		if err != nil {
			return err
		}
		if err := s.setOption(s.app.wasmGrantKey(slug), string(encoded)); err != nil {
			return err
		}
		delete(s.cache, "imgHosts")
		ok = true
		return nil
	})
	if err != nil {
		s.app.logError("save wasm capability grant failed", err)
		return false
	}
	return ok
}

func (a *App) loadWasmRuntimeLocked(ctx context.Context, slug, dir string) error {
	requiredRaw, err := a.GetOption(ctx, "require_signed_packages", "1")
	if err != nil {
		return err
	}
	state := a.inspectPackageSignature("plugin", slug, dir, requiredRaw == "1")
	if !acceptPackageSignature(state) {
		return errors.New("Wasm package signature rejected: " + state.Reason)
	}
	m, digest, err := a.readWasmManifest(slug)
	if err != nil {
		return err
	}
	for _, hookName := range m.Hooks {
		if !allowedWasmHooks[hookName] {
			return errors.New("wasm hook is not allowed: " + hookName)
		}
	}
	grant := wasm.Grant{}
	if raw, err := a.GetOption(ctx, a.wasmGrantKey(slug), ""); err == nil && raw != "" {
		var stored wasmGrantRecord
		if json.Unmarshal([]byte(raw), &stored) == nil && stored.Digest == digest {
			if normalized, nerr := wasm.NormalizeGrant(m, stored.Grant); nerr == nil {
				grant = normalized
			}
		}
	}
	rt, err := wasm.LoadPluginBound(ctx, dir, &wasmAppHost{app: a}, grant, wasm.Options{Timeout: runtimeWasmTimeout, NetworkTimeout: runtimeWasmNetworkTimeout})
	if err != nil {
		return err
	}
	if err := a.registerRuntimeHooksLocked(slug, rt, m.Hooks); err != nil {
		_ = rt.Close(context.Background())
		return err
	}
	a.extRuntimes[slug] = func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_ = rt.Close(closeCtx)
	}
	return nil
}

// wasmExtMediaHosts 将已确认启用 Wasm 插件的 ext_media 授权并入全站外链图片白名单。
func (s *reqState) wasmExtMediaHosts() []string {
	out := []string{}
	for _, slug := range s.optJSONStrings("active_plugins") {
		if _, builtin := s.app.builtinModules[slug]; builtin || !pluginSlugPattern.MatchString(slug) {
			continue
		}
		if !s.app.isWasmDir(slug) {
			continue
		}
		m, digest, err := s.app.readWasmManifest(slug)
		if err != nil {
			continue
		}
		raw := s.opt(s.app.wasmGrantKey(slug), "")
		var stored wasmGrantRecord
		if raw == "" || json.Unmarshal([]byte(raw), &stored) != nil || stored.Digest != digest {
			continue
		}
		if normalized, err := wasm.NormalizeGrant(m, stored.Grant); err == nil {
			out = append(out, normalized.ExtMedia...)
		}
	}
	return out
}

func (a *App) isWasmDir(slug string) bool {
	dir := filepath.Join(a.cfg.PluginDir, slug)
	if !fileExists(filepath.Join(dir, "plugin.json")) {
		return false
	}
	return a.isWasmPackage(dir)
}
