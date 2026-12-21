// Package signature 实现 My-Blog 扩展包的 Ed25519 供应链签名校验。
// 签名覆盖包内除顶层 package.sig 外的全部普通文件，并绑定包类型与 slug，防止跨类型替换。
package signature

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	// EnvelopeName 是位于包根目录的签名清单文件名。
	EnvelopeName = "package.sig"
	// Algorithm 是唯一支持的签名算法。
	Algorithm = "ed25519"
	domain    = "myblog-package-v1"
)

var (
	// ErrNoSignature 表示受保护包缺少 package.sig。
	ErrNoSignature = errors.New("package signature missing")
	// ErrUnknownKey 表示签名密钥不在受信公钥集合。
	ErrUnknownKey = errors.New("package signed by an untrusted key")
	// ErrDigestMismatch 表示包内容与已签名摘要不一致。
	ErrDigestMismatch = errors.New("package content digest mismatch")
	// ErrBadSignature 表示 Ed25519 验签失败。
	ErrBadSignature = errors.New("package signature invalid")
	// ErrInvalidPackage 表示包目录/签名清单格式非法。
	ErrInvalidPackage = errors.New("invalid signed package")
)

//go:embed trusted/*.pem
var trustedFS embed.FS

// Envelope 是 package.sig 的 JSON 模型。
type Envelope struct {
	Alg       string `json:"alg"`
	KeyID     string `json:"key_id"`
	Digest    string `json:"digest"`
	Signature string `json:"signature"`
}

// Result 描述一次成功的验签。
type Result struct {
	KeyID  string
	Digest string
}

// TrustStore 持有内置公钥与部署方额外配置的公钥。
type TrustStore struct {
	keys map[string]ed25519.PublicKey
	ids  []string
}

func publicKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// ParsePublicKey 解析 PKIX PEM、32 字节 hex/base64 或原始 32 字节公钥。
func ParsePublicKey(raw []byte) (ed25519.PublicKey, error) {
	// 原始 32 字节公钥是高熵二进制，首尾字节可能恰为空白；必须在 TrimSpace 之前按长度识别。
	if len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(append([]byte(nil), raw...)), nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty public key")
	}
	if block, _ := pem.Decode(trimmed); block != nil {
		if block.Type != "PUBLIC KEY" {
			return nil, errors.New("not a PUBLIC KEY PEM block")
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		pub, ok := parsed.(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return nil, errors.New("not an Ed25519 public key")
		}
		return append(ed25519.PublicKey(nil), pub...), nil
	}
	if decoded, err := hex.DecodeString(string(trimmed)); err == nil && len(decoded) == ed25519.PublicKeySize {
		return ed25519.PublicKey(decoded), nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if decoded, err := enc.DecodeString(string(trimmed)); err == nil && len(decoded) == ed25519.PublicKeySize {
			return ed25519.PublicKey(decoded), nil
		}
	}
	return nil, errors.New("unsupported public key encoding")
}

// ParsePrivateKey 解析 32 字节 seed hex、64 字节 hex 或 PKCS8 PEM，仅签名工具/测试使用。
func ParsePrivateKey(raw []byte) (ed25519.PrivateKey, error) {
	trimmed := bytes.TrimSpace(raw)
	if block, _ := pem.Decode(trimmed); block != nil {
		if block.Type != "PRIVATE KEY" {
			return nil, errors.New("not a PRIVATE KEY PEM block")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok || len(priv) != ed25519.PrivateKeySize {
			return nil, errors.New("not an Ed25519 private key")
		}
		return append(ed25519.PrivateKey(nil), priv...), nil
	}
	decoded, err := hex.DecodeString(string(trimmed))
	if err != nil {
		return nil, errors.New("private key must be PEM or hex seed")
	}
	switch len(decoded) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(decoded), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(decoded), nil
	default:
		return nil, errors.New("invalid Ed25519 private key size")
	}
}

func (s *TrustStore) add(pub ed25519.PublicKey) {
	if s.keys == nil {
		s.keys = map[string]ed25519.PublicKey{}
	}
	id := publicKeyID(pub)
	if _, exists := s.keys[id]; !exists {
		s.keys[id] = append(ed25519.PublicKey(nil), pub...)
		s.ids = append(s.ids, id)
		sort.Strings(s.ids)
	}
}

// DefaultTrustStore 从编译内置的 trusted/*.pem 构造受信集合。
func DefaultTrustStore() (*TrustStore, error) {
	store := &TrustStore{}
	entries, err := fs.ReadDir(trustedFS, "trusted")
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		raw, err := trustedFS.ReadFile("trusted/" + entry.Name())
		if err != nil {
			return nil, err
		}
		pub, err := ParsePublicKey(raw)
		if err != nil {
			return nil, fmt.Errorf("embedded public key %s invalid: %w", entry.Name(), err)
		}
		store.add(pub)
	}
	if len(store.keys) == 0 {
		return nil, errors.New("no embedded Ed25519 public key configured")
	}
	return store, nil
}

// LoadTrustStore 加载内置公钥并叠加部署方目录中的 *.pub/*.pem 公钥；目录配置非法时 fail-closed。
func LoadTrustStore(extraDir string) (*TrustStore, error) {
	store, err := DefaultTrustStore()
	if err != nil {
		return nil, err
	}
	if extraDir == "" {
		return store, nil
	}
	entries, err := os.ReadDir(extraDir)
	if err != nil {
		return nil, fmt.Errorf("read trusted key directory: %w", err)
	}
	root, err := os.OpenRoot(extraDir)
	if err != nil {
		return nil, fmt.Errorf("open trusted key directory: %w", err)
	}
	defer root.Close()
	loaded := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := strings.ToLower(entry.Name())
		if !strings.HasSuffix(name, ".pub") && !strings.HasSuffix(name, ".pem") {
			continue
		}
		info, err := root.Lstat(entry.Name())
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 16384 {
			return nil, fmt.Errorf("invalid trusted public key file %s", entry.Name())
		}
		raw, err := root.ReadFile(entry.Name())
		if err != nil {
			return nil, err
		}
		pub, err := ParsePublicKey(raw)
		if err != nil {
			return nil, fmt.Errorf("trusted public key %s invalid: %w", entry.Name(), err)
		}
		store.add(pub)
		loaded++
	}
	if loaded == 0 {
		return nil, errors.New("trusted key directory contains no .pub/.pem public keys")
	}
	return store, nil
}

// KeyIDs 返回受信公钥 ID 的稳定排序副本，供后台/审计展示。
func (s *TrustStore) KeyIDs() []string {
	if s == nil {
		return nil
	}
	return append([]string(nil), s.ids...)
}

// PackageDigest 计算包规范摘要：按相对路径字典序逐文件绑定 SHA-256，排除顶层 package.sig。
func PackageDigest(root string) (string, error) {
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("%w: package root must be a directory", ErrInvalidPackage)
	}
	var paths []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == EnvelopeName {
			if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
				return fmt.Errorf("%w: signature manifest must be a regular file", ErrInvalidPackage)
			}
			return nil
		}
		if strings.ContainsAny(rel, "\\\x00\r\n") || strings.HasPrefix(rel, "/") || strings.Contains(rel, "..") {
			return fmt.Errorf("%w: unsafe package path", ErrInvalidPackage)
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink not allowed", ErrInvalidPackage)
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%w: special file not allowed", ErrInvalidPackage)
		}
		paths = append(paths, rel)
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(paths)
	pkgRoot, err := os.OpenRoot(root)
	if err != nil {
		return "", err
	}
	defer pkgRoot.Close()
	h := sha256.New()
	h.Write([]byte(domain + "\n"))
	for _, rel := range paths {
		f, err := pkgRoot.Open(filepath.FromSlash(rel))
		if err != nil {
			return "", err
		}
		fh := sha256.New()
		n, copyErr := io.Copy(fh, io.LimitReader(f, (64<<20)+1))
		closeErr := f.Close()
		if copyErr != nil {
			return "", copyErr
		}
		if closeErr != nil {
			return "", closeErr
		}
		if n > 64<<20 {
			return "", fmt.Errorf("%w: file exceeds 64 MiB", ErrInvalidPackage)
		}
		h.Write([]byte(rel))
		h.Write([]byte{0})
		h.Write([]byte(hex.EncodeToString(fh.Sum(nil))))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func signedMessage(kind, slug, digest string) []byte {
	return []byte(domain + "\x00" + kind + "\x00" + slug + "\x00" + digest)
}

func validKindSlug(kind, slug string) bool {
	if kind != "plugin" && kind != "theme" {
		return false
	}
	if slug == "" || len(slug) > 64 {
		return false
	}
	for _, c := range slug {
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// ReadEnvelope 读取并严格解析 package.sig；不存在返回 ErrNoSignature。
func ReadEnvelope(root string) (Envelope, error) {
	var e Envelope
	info, err := os.Lstat(filepath.Join(root, EnvelopeName))
	if errors.Is(err, fs.ErrNotExist) {
		return e, ErrNoSignature
	}
	if err != nil {
		return e, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 4096 {
		return e, fmt.Errorf("%w: bad signature manifest file", ErrInvalidPackage)
	}
	pkgRoot, err := os.OpenRoot(root)
	if err != nil {
		return e, err
	}
	defer pkgRoot.Close()
	f, err := pkgRoot.Open(EnvelopeName)
	if err != nil {
		return e, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, 4097))
	closeErr := f.Close()
	if readErr != nil {
		return e, readErr
	}
	if closeErr != nil {
		return e, closeErr
	}
	if len(raw) > 4096 {
		return e, fmt.Errorf("%w: bad signature manifest file", ErrInvalidPackage)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return e, fmt.Errorf("%w: signature JSON", ErrInvalidPackage)
	}
	if dec.More() {
		return e, fmt.Errorf("%w: trailing signature data", ErrInvalidPackage)
	}
	if e.Alg != Algorithm || len(e.KeyID) != 64 || len(e.Digest) != 64 {
		return e, fmt.Errorf("%w: unsupported signature fields", ErrInvalidPackage)
	}
	return e, nil
}

// VerifyPackage 校验包摘要与 Ed25519 签名。任何缺签、未知密钥、内容篡改或格式错误都拒绝。
func VerifyPackage(kind, slug, root string, store *TrustStore) (Result, error) {
	var res Result
	if !validKindSlug(kind, slug) {
		return res, fmt.Errorf("%w: invalid kind or slug", ErrInvalidPackage)
	}
	if store == nil {
		return res, ErrUnknownKey
	}
	env, err := ReadEnvelope(root)
	if err != nil {
		return res, err
	}
	pub, ok := store.keys[env.KeyID]
	if !ok {
		return res, ErrUnknownKey
	}
	digest, err := PackageDigest(root)
	if err != nil {
		return res, err
	}
	if !strings.EqualFold(env.Digest, digest) {
		return res, ErrDigestMismatch
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return res, ErrBadSignature
	}
	if !ed25519.Verify(pub, signedMessage(kind, slug, digest), sig) {
		return res, ErrBadSignature
	}
	return Result{KeyID: env.KeyID, Digest: digest}, nil
}

// VerifyOptional 用于非强制场景：无签名返回 (Result{}, ErrNoSignature)，有签名则必须完整有效。
func VerifyOptional(kind, slug, root string, store *TrustStore) (Result, error) {
	if _, err := os.Lstat(filepath.Join(root, EnvelopeName)); errors.Is(err, fs.ErrNotExist) {
		return Result{}, ErrNoSignature
	}
	return VerifyPackage(kind, slug, root, store)
}

// SignPackage 生成并原子写入 package.sig；调用方必须安全保管私钥，仓库与运行数据不保存私钥。
func SignPackage(kind, slug, root string, priv ed25519.PrivateKey) (Envelope, error) {
	var env Envelope
	if !validKindSlug(kind, slug) {
		return env, fmt.Errorf("%w: invalid kind or slug", ErrInvalidPackage)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return env, errors.New("invalid Ed25519 private key")
	}
	digest, err := PackageDigest(root)
	if err != nil {
		return env, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	env = Envelope{
		Alg: Algorithm, KeyID: publicKeyID(pub), Digest: digest,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, signedMessage(kind, slug, digest))),
	}
	encoded, err := json.Marshal(env)
	if err != nil {
		return Envelope{}, err
	}
	encoded = append(encoded, '\n')
	tmp, err := os.CreateTemp(root, ".package-sig-*.tmp")
	if err != nil {
		return Envelope{}, err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		cleanup()
		return Envelope{}, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return Envelope{}, err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return Envelope{}, err
	}
	dest := filepath.Join(root, EnvelopeName)
	if err := os.Remove(dest); err != nil && !errors.Is(err, fs.ErrNotExist) {
		cleanup()
		return Envelope{}, err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		cleanup()
		return Envelope{}, err
	}
	return env, nil
}
