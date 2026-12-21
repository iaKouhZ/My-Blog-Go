package app

import (
	"context"
	"errors"
	"os"
	"strings"

	"myblog/internal/signature"
)

// packageSignatureState 是后台展示与安装门禁共用的验签结果，不包含任何密钥材料。
type packageSignatureState struct {
	Required bool
	Present  bool
	Valid    bool
	KeyID    string
	Reason   string
}

func signatureReason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, signature.ErrNoSignature):
		return "missing"
	case errors.Is(err, signature.ErrUnknownKey):
		return "untrusted_key"
	case errors.Is(err, signature.ErrDigestMismatch):
		return "digest_mismatch"
	case errors.Is(err, signature.ErrBadSignature):
		return "bad_signature"
	case errors.Is(err, signature.ErrInvalidPackage):
		return "invalid_package"
	default:
		return "verification_error"
	}
}

// inspectPackageSignature 总是尝试验签；required 只影响调用方是否接受无签名/无效签名。
func (a *App) inspectPackageSignature(kind, slug, root string, required bool) packageSignatureState {
	state := packageSignatureState{Required: required}
	// 仅在包根目录边界内探测签名信封，避免符号链接或路径片段指向其它位置。
	if pkgRoot, err := os.OpenRoot(root); err == nil {
		defer pkgRoot.Close()
		if info, err := pkgRoot.Lstat(signature.EnvelopeName); err == nil && info.Mode().IsRegular() {
			state.Present = true
		}
	}
	if a == nil || a.signatures == nil || len(a.signatures.KeyIDs()) == 0 {
		state.Reason = "trust_store_missing"
		return state
	}
	result, err := signature.VerifyPackage(kind, slug, root, a.signatures)
	if err != nil {
		state.Reason = signatureReason(err)
		return state
	}
	state.Valid = true
	state.KeyID = result.KeyID
	return state
}

// acceptPackageSignature：强制开启时仅有效签名放行；关闭时无签名可放行，但携带的签名若损坏/未知仍拒绝，
// 避免“有签名却不验”的伪安全感。
func acceptPackageSignature(state packageSignatureState) bool {
	if state.Required {
		return state.Valid
	}
	return !state.Present || state.Valid
}

func (s *reqState) signatureRequired() bool {
	return s.opt("require_signed_packages", "1") == "1"
}

func signatureDeniedMessage(s *reqState, state packageSignatureState, prefix string) string {
	reason := state.Reason
	if state.Required && !state.Present {
		reason = "missing"
	}
	if reason == "" {
		reason = "invalid_package"
	}
	fallback := "扩展包签名校验失败（%s）。仅签名包模式已开启：请由受信任发布者使用受信 Ed25519 私钥签名，并将公钥部署到 MYBLOG_TRUSTED_KEY_DIR；或由管理员在安全设置中显式关闭该开关。"
	if prefix != "" {
		fallback = prefix + " " + fallback
	}
	return adminMsg(s, "admin.signature.invalid", fallback, reason)
}

func (a *App) trustedKeyIDs() []string {
	if a == nil || a.signatures == nil {
		return []string{}
	}
	return a.signatures.KeyIDs()
}

// dynamicPluginDefaults 读取插件清单声明的 default_options，用于内核生成的键值配置表单。
func (a *App) dynamicPluginDefaults(slug string) (map[string]string, bool) {
	if !pluginSlugPattern.MatchString(slug) {
		return nil, false
	}
	manifest, _, err := a.readWasmManifest(slug)
	if err != nil || len(manifest.DefaultOptions) == 0 {
		return nil, false
	}
	out := map[string]string{}
	for k, v := range manifest.DefaultOptions {
		if !settingKeyPattern.MatchString(k) || len(v) > 4096 || strings.ContainsRune(v, 0) {
			return nil, false
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

// seedPluginDefaults 仅在 plugin_data 键完全不存在时写入清单默认值，不覆盖管理员已有配置。
func (a *App) seedPluginDefaults(ctx context.Context, slug string) error {
	defaults, ok := a.dynamicPluginDefaults(slug)
	if !ok {
		return nil
	}
	for key, value := range defaults {
		row, err := a.db.Query("plugin_data").
			Where("plugin", "=", slug).Where("scope", "=", "global").Where("user_id", "=", 0).Where("data_key", "=", key).
			First(ctx, "data_key")
		if err != nil {
			return err
		}
		if row != nil {
			continue
		}
		if err := a.pluginDataSet(ctx, slug, "global", 0, key, value, 0); err != nil {
			return err
		}
	}
	return nil
}
