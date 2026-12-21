package signature

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, []byte, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(pub)
	privDER, _ := x509.MarshalPKCS8PrivateKey(priv)
	return pub, priv, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
}

func makePackage(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"plugin.json":            `{"slug":"demo","version":"1.0.0","hooks":["front_footer"]}`,
		"plugin.wasm":            "\x00asm\x01\x00\x00\x00fake-for-signature-test",
		"assets/style.css":       ".x{color:red}",
		"README.md":              "说明",
		"nested/deeper/data.txt": "abc",
	}
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestEmbeddedTrustAndKeyParsing(t *testing.T) {
	store, err := DefaultTrustStore()
	if err != nil {
		t.Fatal(err)
	}
	if len(store.KeyIDs()) == 0 || len(store.KeyIDs()[0]) != 64 {
		t.Fatalf("missing embedded key: %#v", store.KeyIDs())
	}
	// 重复加载相同内置公钥不产生重复 ID，排序稳定。
	again, err := LoadTrustStore("")
	if err != nil || strings.Join(store.KeyIDs(), ",") != strings.Join(again.KeyIDs(), ",") {
		t.Fatalf("embedded store unstable: %v", err)
	}
	pub, _, pubPEM, privPEM := newTestKey(t)
	for name, raw := range map[string][]byte{
		"pem": pubPEM, "hex": []byte(hex.EncodeToString(pub)), "base64": []byte(base64.StdEncoding.EncodeToString(pub)), "raw": pub,
	} {
		parsed, err := ParsePublicKey(raw)
		if err != nil || !parsed.Equal(pub) {
			t.Errorf("public key parse %s: %v", name, err)
		}
	}
	whitespaceEdges := make([]byte, ed25519.PublicKeySize)
	whitespaceEdges[0], whitespaceEdges[len(whitespaceEdges)-1] = ' ', '\n'
	if parsed, err := ParsePublicKey(whitespaceEdges); err != nil || !bytes.Equal(parsed, whitespaceEdges) {
		t.Errorf("raw public key with whitespace-valued edge bytes must not be trimmed: %v", err)
	}
	priv, err := ParsePrivateKey(privPEM)
	if err != nil || !priv.Public().(ed25519.PublicKey).Equal(pub) {
		t.Fatalf("private key parse: %v", err)
	}
	if _, err := ParsePublicKey([]byte("bad")); err == nil {
		t.Fatal("bad public key accepted")
	}
}

func TestSignVerifyCanonicalDigestAndTamper(t *testing.T) {
	pub, priv, pubPEM, _ := newTestKey(t)
	root := makePackage(t)
	baseDigest, err := PackageDigest(root)
	if err != nil || len(baseDigest) != 64 {
		t.Fatalf("digest: %v %q", err, baseDigest)
	}
	// 摘要覆盖嵌套路径/内容，但顶层 package.sig 本身被排除。
	if err := os.WriteFile(filepath.Join(root, EnvelopeName), []byte("ignored-until-validated"), 0o600); err != nil {
		t.Fatal(err)
	}
	if d, err := PackageDigest(root); err != nil || d != baseDigest {
		t.Fatalf("package.sig must not affect digest: %v", err)
	}
	env, err := SignPackage("plugin", "demo", root, priv)
	if err != nil {
		t.Fatal(err)
	}
	extraDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(extraDir, "release.pub.pem"), pubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := LoadTrustStore(extraDir)
	if err != nil {
		t.Fatal(err)
	}
	result, err := VerifyPackage("plugin", "demo", root, store)
	if err != nil {
		t.Fatalf("verify signed package: %v", err)
	}
	if result.KeyID != publicKeyID(pub) || result.Digest != env.Digest {
		t.Fatalf("verify result mismatch: %#v env=%#v", result, env)
	}
	if _, err := VerifyOptional("plugin", "demo", root, store); err != nil {
		t.Fatalf("optional verify existing sig: %v", err)
	}

	cases := []struct {
		name, kind, slug string
		store            *TrustStore
		want             error
	}{
		{"wrong kind", "theme", "demo", store, ErrBadSignature},
		{"wrong slug", "plugin", "other", store, ErrBadSignature},
		{"missing trust", "plugin", "demo", &TrustStore{}, ErrUnknownKey},
	}
	for _, tc := range cases {
		if _, err := VerifyPackage(tc.kind, tc.slug, root, tc.store); !errors.Is(err, tc.want) {
			t.Errorf("%s: err=%v want %v", tc.name, err, tc.want)
		}
	}
	// 修改任意非签名文件 → 摘要不符。
	orig, _ := os.ReadFile(filepath.Join(root, "nested", "deeper", "data.txt"))
	_ = os.WriteFile(filepath.Join(root, "nested", "deeper", "data.txt"), []byte("abcd"), 0o600)
	if _, err := VerifyPackage("plugin", "demo", root, store); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("tampered file err=%v want digest mismatch", err)
	}
	_ = os.WriteFile(filepath.Join(root, "nested", "deeper", "data.txt"), orig, 0o600)
	// 改签名 base64 → 验签失败。
	badSig := env
	decoded, _ := base64.StdEncoding.DecodeString(env.Signature)
	decoded[0] ^= 0xff
	badSig.Signature = base64.StdEncoding.EncodeToString(decoded)
	raw, _ := json.Marshal(badSig)
	_ = os.WriteFile(filepath.Join(root, EnvelopeName), raw, 0o600)
	if _, err := VerifyPackage("plugin", "demo", root, store); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("bad signature err=%v", err)
	}
	// 旧签名无法复用在新包上；重签名后恢复有效。
	if _, err := SignPackage("plugin", "demo", root, priv); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPackage("plugin", "demo", root, store); err != nil {
		t.Fatalf("re-sign failed: %v", err)
	}
}

func TestMissingMalformedAndSymlinkRejected(t *testing.T) {
	_, priv, pubPEM, _ := newTestKey(t)
	extraDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(extraDir, "k.pem"), pubPEM, 0o600)
	store, err := LoadTrustStore(extraDir)
	if err != nil {
		t.Fatal(err)
	}
	root := makePackage(t)
	if _, err := VerifyPackage("plugin", "demo", root, store); !errors.Is(err, ErrNoSignature) {
		t.Fatalf("missing sig err=%v", err)
	}
	if _, err := VerifyOptional("plugin", "demo", root, store); !errors.Is(err, ErrNoSignature) {
		t.Fatalf("optional missing err=%v", err)
	}
	_ = os.WriteFile(filepath.Join(root, EnvelopeName), []byte(`{"alg":"rsa","key_id":"x","digest":"y","signature":"z"}`), 0o600)
	if _, err := VerifyPackage("plugin", "demo", root, store); !errors.Is(err, ErrInvalidPackage) {
		t.Fatalf("malformed envelope err=%v", err)
	}
	_ = os.WriteFile(filepath.Join(root, EnvelopeName), []byte(`{"alg":"ed25519","key_id":"`+strings.Repeat("a", 64)+`","digest":"`+strings.Repeat("b", 64)+`","signature":"!!!"}`), 0o600)
	// 摘要先于签名校验，内容未变则进入签名校验并拒绝未知 key；先测试未知 key。
	if _, err := VerifyPackage("plugin", "demo", root, store); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key err=%v", err)
	}
	_ = os.Remove(filepath.Join(root, EnvelopeName))
	if _, err := SignPackage("invalid", "demo", root, priv); !errors.Is(err, ErrInvalidPackage) {
		t.Fatalf("invalid kind sign err=%v", err)
	}
	// 符号链接普通文件拒绝（Windows 无权限时跳过创建分支）。
	link := filepath.Join(root, "link.txt")
	if err := os.Symlink(filepath.Join(root, "README.md"), link); err == nil {
		if _, err := PackageDigest(root); !errors.Is(err, ErrInvalidPackage) {
			t.Fatalf("symlink err=%v", err)
		}
	}
	// 配置非法公钥目录 fail-closed。
	badDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(badDir, "bad.pub"), []byte("not-a-key"), 0o600)
	if _, err := LoadTrustStore(badDir); err == nil {
		t.Fatal("invalid extra public key accepted")
	}
	if _, err := LoadTrustStore(filepath.Join(badDir, "missing")); err == nil {
		t.Fatal("missing trusted directory accepted")
	}
}
