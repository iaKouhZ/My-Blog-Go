// Package wasm 提供 L3 插件与 theme-renderer 的零能力默认 wazero 宿主。
package wasm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

var (
	slugPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	versionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$`)
	hookPattern    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	hostPattern    = regexp.MustCompile(`^(?:\*\.)?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$`)
	optionKeyRE    = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
)

// Capabilities 是清单声明的能力上限；运行时只按管理员授权子集放行。
type Capabilities struct {
	Storage   bool     `json:"storage"`
	Clock     bool     `json:"clock"`
	HTTPFetch []string `json:"http_fetch"`
	ExtMedia  []string `json:"ext_media"`
}

// Manifest 是 Wasm 插件清单。
type Manifest struct {
	Slug         string       `json:"slug"`
	Name         string       `json:"name"`
	Version      string       `json:"version"`
	Description  string       `json:"description"`
	Author       string       `json:"author"`
	Hooks        []string     `json:"hooks"`
	Capabilities Capabilities `json:"capabilities"`
	// DefaultOptions 只声明可配置的插件数据键，内核按白名单生成设置表单并在启用时补缺省。
	DefaultOptions map[string]string `json:"default_options,omitempty"`
}

// Grant 是管理员实际授权的能力子集，绑定在清单摘要上。
type Grant struct {
	Storage   bool     `json:"storage"`
	Clock     bool     `json:"clock"`
	HTTPFetch []string `json:"http_fetch"`
	ExtMedia  []string `json:"ext_media"`
}

func normalizeCapabilityHost(raw string) (string, bool) {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if len(host) == 0 || len(host) > 253 || !hostPattern.MatchString(host) || !strings.Contains(host, ".") || host == "localhost" {
		return "", false
	}
	return host, true
}

func normalizeHostList(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		host, ok := normalizeCapabilityHost(raw)
		if !ok {
			return nil, fmt.Errorf("invalid capability host %q", raw)
		}
		if !seen[host] {
			seen[host] = true
			out = append(out, host)
		}
	}
	sort.Strings(out)
	return out, nil
}

// ParseManifest 解析并校验插件清单；摘要对原始字节计算，任何清单变更都需重新授权。
func ParseManifest(raw []byte) (Manifest, string, error) {
	var m Manifest
	if len(raw) == 0 || len(raw) > 65536 {
		return m, "", errors.New("manifest size invalid")
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, "", fmt.Errorf("manifest JSON invalid: %w", err)
	}
	if !slugPattern.MatchString(m.Slug) {
		return m, "", errors.New("manifest slug invalid")
	}
	if !versionPattern.MatchString(m.Version) {
		return m, "", errors.New("manifest version invalid")
	}
	if len(m.Hooks) < 1 || len(m.Hooks) > 16 {
		return m, "", errors.New("manifest hooks count invalid")
	}
	seen := map[string]bool{}
	for _, hook := range m.Hooks {
		if !hookPattern.MatchString(hook) || seen[hook] {
			return m, "", errors.New("manifest hook name invalid or duplicated")
		}
		seen[hook] = true
	}
	httpHosts, err := normalizeHostList(m.Capabilities.HTTPFetch)
	if err != nil {
		return m, "", err
	}
	mediaHosts, err := normalizeHostList(m.Capabilities.ExtMedia)
	if err != nil {
		return m, "", err
	}
	m.Capabilities.HTTPFetch = httpHosts
	m.Capabilities.ExtMedia = mediaHosts
	if len(m.DefaultOptions) > 32 {
		return m, "", errors.New("default_options exceeds 32 entries")
	}
	for key, val := range m.DefaultOptions {
		if !optionKeyRE.MatchString(key) || len(val) > 4096 || !utf8.ValidString(val) {
			return m, "", fmt.Errorf("default option %q invalid", key)
		}
	}
	sum := sha256.Sum256(raw)
	return m, hex.EncodeToString(sum[:]), nil
}

// ValidateGrant 拒绝超出声明范围的任何授权项。
func ValidateGrant(m Manifest, g Grant) error {
	if g.Storage && !m.Capabilities.Storage {
		return errors.New("storage capability was not declared")
	}
	if g.Clock && !m.Capabilities.Clock {
		return errors.New("clock capability was not declared")
	}
	declaredHTTP := map[string]bool{}
	for _, h := range m.Capabilities.HTTPFetch {
		declaredHTTP[h] = true
	}
	for _, h := range g.HTTPFetch {
		norm, ok := normalizeCapabilityHost(h)
		if !ok || !declaredHTTP[norm] {
			return fmt.Errorf("http_fetch host %q was not declared", h)
		}
	}
	declaredMedia := map[string]bool{}
	for _, h := range m.Capabilities.ExtMedia {
		declaredMedia[h] = true
	}
	for _, h := range g.ExtMedia {
		norm, ok := normalizeCapabilityHost(h)
		if !ok || !declaredMedia[norm] {
			return fmt.Errorf("ext_media host %q was not declared", h)
		}
	}
	return nil
}

// NormalizeGrant 规范化授权集合并校验其为声明子集。
func NormalizeGrant(m Manifest, g Grant) (Grant, error) {
	httpHosts, err := normalizeHostList(g.HTTPFetch)
	if err != nil {
		return Grant{}, err
	}
	mediaHosts, err := normalizeHostList(g.ExtMedia)
	if err != nil {
		return Grant{}, err
	}
	normalized := Grant{Storage: g.Storage, Clock: g.Clock, HTTPFetch: httpHosts, ExtMedia: mediaHosts}
	if err := ValidateGrant(m, normalized); err != nil {
		return Grant{}, err
	}
	return normalized, nil
}

// ContainsHost 支持精确域名与单层通配 *.example.com（不含裸 example.com）。
func ContainsHost(list []string, host string) bool {
	host = strings.ToLower(host)
	for _, raw := range list {
		rule := strings.ToLower(raw)
		if strings.HasPrefix(rule, "*.") {
			suffix := rule[1:]
			if len(host) > len(suffix) && strings.HasSuffix(host, suffix) {
				return true
			}
		} else if host == rule {
			return true
		}
	}
	return false
}
