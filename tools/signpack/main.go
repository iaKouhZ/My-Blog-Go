// signpack 是维护者离线工具：生成 Ed25519 发布密钥、签名扩展包、按内置/额外公钥验签。
// 私钥永远不会被服务二进制读取或写入运行数据。
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"myblog/internal/signature"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		keygen(os.Args[2:])
	case "sign":
		sign(os.Args[2:])
	case "verify":
		verify(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: signpack keygen -out-dir DIR -prefix NAME | sign -kind plugin|theme -slug SLUG -dir DIR -key PRIVATE.pem | verify -kind ... -slug ... -dir DIR [-key-dir DIR]")
}

func keygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	outDir := fs.String("out-dir", ".", "private/public key output directory")
	prefix := fs.String("prefix", "myblog-release", "output file prefix")
	_ = fs.Parse(args)
	if *prefix == "" || filepath.Base(*prefix) != *prefix {
		fail(errors.New("prefix must be a simple file name"))
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		fail(err)
	}
	root, err := os.OpenRoot(*outDir)
	if err != nil {
		fail(err)
	}
	defer root.Close()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fail(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		fail(err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		fail(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	privName := *prefix + ".private.pem"
	pubName := *prefix + ".pub.pem"
	privPath := filepath.Join(*outDir, privName)
	pubPath := filepath.Join(*outDir, pubName)
	if err := writeExclusive(root, privName, privPEM, 0o600); err != nil {
		fail(err)
	}
	if err := writeExclusive(root, pubName, pubPEM, 0o644); err != nil {
		_ = root.Remove(privName)
		fail(err)
	}
	sum := sha256.Sum256(pub)
	fmt.Printf("generated key_id=%s\npublic=%s\nprivate=%s\n", hex.EncodeToString(sum[:]), pubPath, privPath)
}

func writeExclusive(root *os.Root, name string, data []byte, perm os.FileMode) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		_ = root.Remove(name)
		return werr
	}
	if cerr != nil {
		return cerr
	}
	return nil
}

func sign(args []string) {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	kind := fs.String("kind", "", "plugin or theme")
	slug := fs.String("slug", "", "package slug")
	dir := fs.String("dir", "", "package directory")
	key := fs.String("key", "", "Ed25519 private key file (PEM, hex seed or raw hex)")
	_ = fs.Parse(args)
	raw, err := os.ReadFile(*key)
	if err != nil {
		fail(err)
	}
	priv, err := signature.ParsePrivateKey(raw)
	if err != nil {
		fail(err)
	}
	env, err := signature.SignPackage(*kind, *slug, *dir, priv)
	if err != nil {
		fail(err)
	}
	fmt.Printf("signed kind=%s slug=%s key_id=%s digest=%s\n", *kind, *slug, env.KeyID, env.Digest)
}

func verify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	kind := fs.String("kind", "", "plugin or theme")
	slug := fs.String("slug", "", "package slug")
	dir := fs.String("dir", "", "package directory")
	keyDir := fs.String("key-dir", "", "optional extra trusted public key directory")
	_ = fs.Parse(args)
	store, err := signature.LoadTrustStore(*keyDir)
	if err != nil {
		fail(err)
	}
	res, err := signature.VerifyPackage(*kind, *slug, *dir, store)
	if err != nil {
		fail(err)
	}
	fmt.Printf("verified kind=%s slug=%s key_id=%s digest=%s\n", *kind, *slug, res.KeyID, res.Digest)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "signpack:", err)
	os.Exit(1)
}
