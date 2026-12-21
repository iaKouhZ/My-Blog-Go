package wasm

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testCertificate(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: dnsName}, DNSNames: []string{dnsName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(parsed)
	return cert, pool
}

type captureHost struct {
	mu      sync.Mutex
	logs    []string
	storage map[string]string
	data    map[string]string
}

func (h *captureHost) Log(_ context.Context, slug, action, result, detail string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.logs = append(h.logs, slug+"|"+action+"|"+result+"|"+detail)
	return nil
}
func (h *captureHost) StorageGet(_ context.Context, slug, key string) (string, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	v, ok := h.storage[slug+":"+key]
	return v, ok, nil
}
func (h *captureHost) StorageSet(_ context.Context, slug, key, value string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.storage[slug+":"+key] = value
	return nil
}
func (h *captureHost) RenderData(_ context.Context, name string) (string, bool) {
	v, ok := h.data[name]
	return v, ok
}

func writePlugin(t *testing.T, manifest string, module []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "plugin.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plugin.wasm"), module, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func parseIPHelper(t *testing.T, value string) net.IP {
	t.Helper()
	ip := net.ParseIP(value)
	if ip == nil {
		t.Fatalf("invalid test IP %q", value)
	}
	return ip
}

func TestPluginInvokeLogAndGrants(t *testing.T) {
	const manifest = `{"slug":"hello-wasm","version":"1.0.0","hooks":["front_footer"],"capabilities":{"storage":true}}`
	mod := buildTestModule(testModuleConfig{exportName: "hook_front_footer", output: `"ok"`, withLog: true})
	dir := writePlugin(t, manifest, mod)
	m, digest, err := ParseManifest([]byte(manifest))
	if err != nil || len(digest) != 64 || m.Slug != "hello-wasm" {
		t.Fatalf("manifest: %v %q", err, digest)
	}
	if _, err := NormalizeGrant(m, Grant{HTTPFetch: []string{"api.example.com"}}); err == nil {
		t.Fatal("undeclared HTTP capability must be rejected")
	}
	host := &captureHost{storage: map[string]string{}, data: map[string]string{}}
	ctx := context.Background()
	rt, err := LoadPlugin(ctx, dir, host, Grant{Storage: true}, Options{Timeout: MaxCallTimeout})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	out, err := rt.Invoke(ctx, "front_footer", map[string]any{"site_name": "测试"})
	if err != nil {
		t.Fatalf("invoke: %v", err)
	}
	if out != "ok" {
		t.Fatalf("output=%#v", out)
	}
	if len(host.logs) != 1 || host.logs[0] != "hello-wasm|test.action|success|detail" {
		t.Fatalf("host log not captured: %#v", host.logs)
	}
	if rt.Digest() != digest || rt.Manifest() == nil || rt.Manifest().Slug != "hello-wasm" {
		t.Fatal("manifest binding mismatch")
	}
	if err := rt.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := rt.Invoke(ctx, "front_footer", nil); err == nil {
		t.Fatal("invoke after close must fail")
	}
}

func TestWASMImportsWASIDeniedAndUnknownExport(t *testing.T) {
	// 任意非空导出名在缺少导出时返回错误；WASI 导入模块由实例化阶段拒绝。
	dir := writePlugin(t, `{"slug":"hello-wasm","version":"1.0.0","hooks":["front_footer"]}`, buildTestModule(testModuleConfig{exportName: "render", output: `"x"`}))
	rt, err := LoadPlugin(context.Background(), dir, nil, Grant{}, Options{Timeout: 40 * time.Millisecond})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	defer rt.Close(context.Background())
	if _, err := rt.Invoke(context.Background(), "front_footer", nil); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("expected missing export, got %v", err)
	}
	// 模块仅导入未知 WASI/随机函数时必须实例化失败，且不会获得任何主机能力。
	wasi := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	wasi = append(wasi, section(1, vec([]byte{0x60, 0x00, 0x00}))...)
	imp := append(wasmString("wasi_snapshot_preview1"), wasmString("fd_write")...)
	imp = append(imp, 0x00, 0x00)
	wasi = append(wasi, section(2, vec(imp))...)
	wasi = append(wasi, section(3, vec([]byte{0x00}))...)
	wasi = append(wasi, section(7, vec(append(wasmString("_start"), 0x00, 0x00)))...)
	wasi = append(wasi, section(10, vec([]byte{0x02, 0x0b}))...)
	wd := writePlugin(t, `{"slug":"wasi-test","version":"1.0.0","hooks":["front_head"]}`, wasi)
	rt2, err := LoadPlugin(context.Background(), wd, nil, Grant{}, Options{})
	if err == nil {
		defer rt2.Close(context.Background())
		if _, invokeErr := rt2.Invoke(context.Background(), "front_head", nil); invokeErr == nil {
			t.Fatal("module importing WASI must not execute")
		}
	}
}

func TestWASMTimeoutAndMemoryLimit(t *testing.T) {
	dir := writePlugin(t, `{"slug":"loop-test","version":"1.0.0","hooks":["front_footer"]}`, buildTestModule(testModuleConfig{infinite: true}))
	rt, err := LoadPlugin(context.Background(), dir, nil, Grant{}, Options{Timeout: 30 * time.Millisecond})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	start := time.Now()
	if _, err := rt.Invoke(context.Background(), "front_footer", nil); err == nil {
		t.Fatal("infinite loop must be interrupted")
	}
	if time.Since(start) > time.Second {
		t.Fatal("timeout enforcement took too long")
	}
	_ = rt.Close(context.Background())

	big := writePlugin(t, `{"slug":"big-memory","version":"1.0.0","hooks":["front_footer"]}`, buildTestModule(testModuleConfig{memoryMin: 300, output: `"ok"`}))
	rtBig, err := LoadPlugin(context.Background(), big, nil, Grant{}, Options{MemoryPages: 256})
	if err == nil {
		defer rtBig.Close(context.Background())
		if _, invokeErr := rtBig.Invoke(context.Background(), "front_footer", nil); invokeErr == nil {
			t.Fatal("module exceeding 16 MiB memory limit must not run")
		}
	}
}

func TestRendererOutputAndSanitizeBoundary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "renderer.wasm")
	if err := os.WriteFile(path, buildTestModule(testModuleConfig{exportName: "render", output: `<p class="from-wasm">hi</p><script>alert(1)</script>`}), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := NewThemeRenderer(context.Background(), path, nil, Options{})
	if err != nil {
		t.Fatalf("renderer: %v", err)
	}
	defer r.Close(context.Background())
	got, err := r.Render(context.Background(), "# hello", map[string]any{"post_id": uint64(3), "language": "zh-CN"})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !strings.Contains(got, `<p class="from-wasm">hi</p>`) || !strings.Contains(got, "<script>") {
		t.Fatalf("runtime should pass candidate HTML to kernel sanitizer boundary: %q", got)
	}
	if _, err := r.rt.Invoke(context.Background(), "front_footer", nil); err == nil {
		t.Fatal("renderer runtime must not accept plugin Invoke")
	}
}

func TestManifestDigestBindsAllCapabilities(t *testing.T) {
	a := `{"slug":"x","version":"1.0.0","hooks":["front_footer"],"capabilities":{"http_fetch":["api.example.com"]}}`
	m1, d1, err := ParseManifest([]byte(a))
	if err != nil {
		t.Fatal(err)
	}
	g, err := NormalizeGrant(m1, Grant{HTTPFetch: []string{"api.example.com"}})
	if err != nil || len(g.HTTPFetch) != 1 {
		t.Fatalf("grant: %v %#v", err, g)
	}
	if _, err := NormalizeGrant(m1, Grant{HTTPFetch: []string{"evil.example"}}); err == nil {
		t.Fatal("out-of-declaration grant must fail")
	}
	b := `{"slug":"x","version":"1.0.0","hooks":["front_footer"],"capabilities":{"http_fetch":["api.example.com","evil.example"]}}`
	_, d2, _ := ParseManifest([]byte(b))
	if d1 == d2 {
		t.Fatal("manifest change must change digest")
	}
	if _, _, err := ParseManifest([]byte(`{"slug":"bad/slug","version":"1.0.0","hooks":["front_footer"]}`)); err == nil {
		t.Fatal("invalid slug accepted")
	}
	raw, _ := json.Marshal(g)
	if !strings.Contains(string(raw), "api.example.com") {
		t.Fatal("grant JSON missing host")
	}
}

func TestPublicIPPolicyAndFetchValidation(t *testing.T) {
	public := []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"}
	for _, s := range public {
		ip := parseIPHelper(t, s)
		if !IsPublicIP(ip) {
			t.Fatalf("public IP %s rejected", s)
		}
	}
	blocked := []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "224.0.0.1", "192.0.2.1"}
	for _, s := range blocked {
		if IsPublicIP(parseIPHelper(t, s)) {
			t.Fatalf("blocked IP %s accepted", s)
		}
	}
	origLookup, origDial := lookupIPAddrFn, dialContextFn
	defer func() { lookupIPAddrFn, dialContextFn = origLookup, origDial }()
	called := false
	lookupIPAddrFn = func(context.Context, string) ([]net.IPAddr, error) {
		called = true
		return []net.IPAddr{{IP: parseIPHelper(t, "127.0.0.1")}}, nil
	}
	// 授权域名解析到内网：必须在拨号前拒绝，且不会触发任何连接。
	_, err := safeHTTPFetch(context.Background(), []byte(`{"url":"https://api.example.com/x"}`), []string{"api.example.com"}, 1024)
	if err == nil || !called {
		t.Fatalf("private DNS should fail after lookup: err=%v called=%v", err, called)
	}
	for _, raw := range []string{
		`{"url":"http://api.example.com/"}`,
		`{"url":"https://user:pass@api.example.com/"}`,
		`{"url":"https://api.example.com:8443/"}`,
		`{"url":"https://evil.example/"}`,
		`{"url":"https://api.example.com.evil/"}`,
		`{"url":"https://127.0.0.1/"}`,
	} {
		if _, err := safeHTTPFetch(context.Background(), []byte(raw), []string{"api.example.com"}, 1024); err == nil {
			t.Fatalf("unexpected success for %s", raw)
		}
	}
}

// buildFetchSidebarModule 生成一个最小模块：导出 hook_front_sidebar，读取静态请求 JSON 调用 env.http_fetch。
func buildFetchSidebarModule(t *testing.T, requestURL string, loopAfter bool) []byte {
	t.Helper()
	typeAlloc := []byte{0x60, 0x01, 0x7f, 0x01, 0x7f}
	typeHandler := []byte{0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7e}
	typeFetch := []byte{0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f}
	var out bytes.Buffer
	out.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})
	out.Write(section(1, vec(typeAlloc, typeHandler, typeFetch)))
	imp := append(wasmString("env"), wasmString("http_fetch")...)
	imp = append(imp, 0x00, 0x02)
	out.Write(section(2, vec(imp)))
	out.Write(section(3, vec([]byte{0x00}, []byte{0x01})))
	out.Write(section(5, vec([]byte{0x00, 0x01})))
	global := []byte{0x7f, 0x01, 0x41}
	global = append(global, sleb64(32768)...)
	global = append(global, 0x0b)
	out.Write(section(6, vec(global)))
	memExport := append(wasmString("memory"), 0x02, 0x00)
	allocExport := append(wasmString("alloc"), 0x00, 0x01)
	handlerExport := append(wasmString("hook_front_sidebar"), 0x00, 0x02)
	out.Write(section(7, vec(memExport, allocExport, handlerExport)))
	allocInstr := []byte{0x01, 0x01, 0x7f, 0x23, 0x00, 0x21, 0x01, 0x23, 0x00, 0x20, 0x00, 0x6a, 0x24, 0x00, 0x20, 0x01, 0x0b}
	allocBody := append(uleb(uint64(len(allocInstr))), allocInstr...)
	const reqPtr = 100
	const respPtr = 1024
	const respMax = 2048
	reqBytes := []byte(`{"url":"` + requestURL + `"}`)
	handlerInstr := []byte{0x00}
	addConst := func(v int64) {
		handlerInstr = append(handlerInstr, 0x41)
		handlerInstr = append(handlerInstr, sleb64(v)...)
	}
	addConst(reqPtr)
	addConst(int64(len(reqBytes)))
	addConst(respPtr)
	addConst(respMax)
	handlerInstr = append(handlerInstr, 0x10, 0x00, 0x1a) // call http_fetch; drop
	if loopAfter {
		handlerInstr = append(handlerInstr, 0x03, 0x40, 0x0c, 0x00, 0x0b)
	} else {
		handlerInstr = append(handlerInstr, 0x42, 0x00)
	}
	handlerInstr = append(handlerInstr, 0x0b)
	handlerBody := append(uleb(uint64(len(handlerInstr))), handlerInstr...)
	out.Write(section(10, vec(allocBody, handlerBody)))
	offsets := []byte{0x41}
	offsets = append(offsets, sleb64(reqPtr)...)
	offsets = append(offsets, 0x0b)
	seg := append([]byte{0x00}, offsets...)
	seg = append(seg, uleb(uint64(len(reqBytes)))...)
	seg = append(seg, reqBytes...)
	out.Write(section(11, vec(seg)))
	return out.Bytes()
}

func TestNetworkTimeoutBudgetSelection(t *testing.T) {
	opts := normalizeOptions(Options{})
	if opts.Timeout != DefaultCallTimeout || opts.NetworkTimeout != DefaultNetworkTimeout {
		t.Fatalf("默认预算异常: timeout=%v network=%v", opts.Timeout, opts.NetworkTimeout)
	}
	if clamped := normalizeOptions(Options{NetworkTimeout: time.Hour}); clamped.NetworkTimeout != MaxNetworkTimeout {
		t.Fatalf("网络预算应夹紧到上限: %v", clamped.NetworkTimeout)
	}
	if explicit := normalizeOptions(Options{NetworkTimeout: 900 * time.Millisecond}); explicit.NetworkTimeout != 900*time.Millisecond {
		t.Fatalf("显式网络预算被改写: %v", explicit.NetworkTimeout)
	}
	const manifest = `{"slug":"fetch-test","version":"1.0.0","hooks":["front_sidebar"],"capabilities":{"http_fetch":["api.example.com"]}}`
	dir := writePlugin(t, manifest, buildFetchSidebarModule(t, "https://api.example.com/ok", false))
	host := &captureHost{storage: map[string]string{}, data: map[string]string{}}
	rt, err := LoadPlugin(context.Background(), dir, host, Grant{HTTPFetch: []string{"api.example.com"}}, Options{Timeout: 50 * time.Millisecond, NetworkTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(context.Background())
	if got := rt.callTimeout(); got != 2*time.Second {
		t.Fatalf("已授权 http_fetch 插件调用预算 = %v，期望 NetworkTimeout", got)
	}
	rtDenied, err := LoadPlugin(context.Background(), dir, host, Grant{}, Options{Timeout: 50 * time.Millisecond, NetworkTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer rtDenied.Close(context.Background())
	if got := rtDenied.callTimeout(); got != 50*time.Millisecond {
		t.Fatalf("未授权/非网络插件调用预算 = %v，期望短预算 Timeout", got)
	}
}

func TestHTTPFetchAuthorizedSlowRequestAndGate(t *testing.T) {
	origLookup, origDial, origRoots := lookupIPAddrFn, dialContextFn, testRootCAs
	defer func() { lookupIPAddrFn, dialContextFn, testRootCAs = origLookup, origDial, origRoots }()
	var hits atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(150 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	cert, roots := testCertificate(t, "api.example.com")
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	testRootCAs = roots
	lookupIPAddrFn = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: parseIPHelper(t, "93.184.216.34")}}, nil
	}
	dialContextFn = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	const manifest = `{"slug":"fetch-test","version":"1.0.0","hooks":["front_sidebar"],"capabilities":{"http_fetch":["api.example.com"]}}`
	dir := writePlugin(t, manifest, buildFetchSidebarModule(t, "https://api.example.com/ok", false))

	host := &captureHost{storage: map[string]string{}, data: map[string]string{}}
	rt, err := LoadPlugin(context.Background(), dir, host, Grant{HTTPFetch: []string{"api.example.com"}}, Options{Timeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(context.Background())
	start := time.Now()
	if _, err := rt.Invoke(context.Background(), "front_sidebar", nil); err != nil {
		t.Fatalf("授权插件慢于 50ms 的模拟请求应完成: %v", err)
	}
	if time.Since(start) < 100*time.Millisecond {
		t.Fatalf("模拟请求未实际耗时可验证网络预算: %v", time.Since(start))
	}
	if hits.Load() != 1 {
		t.Fatalf("慢请求命中次数 = %d，期望 1", hits.Load())
	}
	for _, entry := range host.logs {
		if strings.Contains(entry, "wasm.capability_denied") {
			t.Fatalf("授权成功请求不应记录能力拒绝: %s", entry)
		}
	}

	host2 := &captureHost{storage: map[string]string{}, data: map[string]string{}}
	rt2, err := LoadPlugin(context.Background(), dir, host2, Grant{}, Options{Timeout: 50 * time.Millisecond, NetworkTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer rt2.Close(context.Background())
	if _, err := rt2.Invoke(context.Background(), "front_sidebar", nil); err != nil {
		t.Fatalf("未授权模块应在短预算内返回: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("未授权 http_fetch 不应发起网络请求: hits=%d", hits.Load())
	}
	foundDenied := false
	for _, entry := range host2.logs {
		if strings.Contains(entry, "fetch-test|wasm.capability_denied|fail|http_fetch:not_authorized") {
			foundDenied = true
		}
	}
	if !foundDenied {
		t.Fatalf("未授权调用缺少 not_authorized 审计: %#v", host2.logs)
	}
}

func TestHTTPFetchNetworkTimeoutAuditReason(t *testing.T) {
	origLookup, origDial, origRoots := lookupIPAddrFn, dialContextFn, testRootCAs
	defer func() { lookupIPAddrFn, dialContextFn, testRootCAs = origLookup, origDial, origRoots }()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	cert, roots := testCertificate(t, "api.example.com")
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	testRootCAs = roots
	lookupIPAddrFn = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: parseIPHelper(t, "93.184.216.34")}}, nil
	}
	dialContextFn = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	const manifest = `{"slug":"fetch-test","version":"1.0.0","hooks":["front_sidebar"],"capabilities":{"http_fetch":["api.example.com"]}}`
	dir := writePlugin(t, manifest, buildFetchSidebarModule(t, "https://api.example.com/slow", false))
	host := &captureHost{storage: map[string]string{}, data: map[string]string{}}
	rt, err := LoadPlugin(context.Background(), dir, host, Grant{HTTPFetch: []string{"api.example.com"}}, Options{Timeout: 50 * time.Millisecond, NetworkTimeout: 800 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(context.Background())
	if _, err := rt.Invoke(context.Background(), "front_sidebar", nil); err == nil {
		t.Fatal("网络超时必须终止调用")
	}
	foundTimeout := false
	for _, entry := range host.logs {
		if strings.Contains(entry, "fetch-test|wasm.capability_denied|fail|http_fetch:timeout") {
			foundTimeout = true
		}
	}
	if !foundTimeout {
		t.Fatalf("网络超时缺少固定分类审计: %#v", host.logs)
	}
}

func TestFetchDiagnosticsAndIPv4Preference(t *testing.T) {
	origLookup, origDial, origRoots := lookupIPAddrFn, dialContextFn, testRootCAs
	defer func() { lookupIPAddrFn, dialContextFn, testRootCAs = origLookup, origDial, origRoots }()
	expectReason := func(t *testing.T, err error, want string) {
		t.Helper()
		if got := fetchFailureReason(err); got != want {
			t.Fatalf("fetch 失败分类 = %q，期望 %q（err=%v）", got, want, err)
		}
	}
	lookupIPAddrFn = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: parseIPHelper(t, "93.184.216.34")}}, nil
	}
	// 未授权主机在 DNS 解析前拒绝。
	_, err := safeHTTPFetch(context.Background(), []byte(`{"url":"https://evil.example/x"}`), []string{"api.example.com"}, 1024)
	expectReason(t, err, fetchReasonNotAuthorized)
	// 非法请求不进入网络阶段。
	_, err = safeHTTPFetch(context.Background(), []byte(`{"url":"http://api.example.com/"}`), []string{"api.example.com"}, 1024)
	expectReason(t, err, fetchReasonInvalidRequest)
	_, err = safeHTTPFetch(context.Background(), []byte(`not-json`), []string{"api.example.com"}, 1024)
	expectReason(t, err, fetchReasonInvalidRequest)

	// DNS 解析失败与任一非公网解析结果分类，且不触发拨号。
	lookupIPAddrFn = func(context.Context, string) ([]net.IPAddr, error) { return nil, errors.New("nxdomain") }
	_, err = safeHTTPFetch(context.Background(), []byte(`{"url":"https://api.example.com/x"}`), []string{"api.example.com"}, 1024)
	expectReason(t, err, fetchReasonDNS)
	dialCalls := 0
	dialContextFn = func(context.Context, string, string) (net.Conn, error) {
		dialCalls++
		return nil, errors.New("should not dial")
	}
	lookupIPAddrFn = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: parseIPHelper(t, "93.184.216.34")}, {IP: parseIPHelper(t, "127.0.0.1")}}, nil
	}
	_, err = safeHTTPFetch(context.Background(), []byte(`{"url":"https://api.example.com/x"}`), []string{"api.example.com"}, 1024)
	expectReason(t, err, fetchReasonNonPublicIP)
	if dialCalls != 0 {
		t.Fatalf("非公网解析结果仍触发了拨号: %d", dialCalls)
	}

	// 拨号失败与拨号超时分类。
	lookupIPAddrFn = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: parseIPHelper(t, "93.184.216.34")}}, nil
	}
	dialContextFn = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no route") }
	_, err = safeHTTPFetch(context.Background(), []byte(`{"url":"https://api.example.com/x"}`), []string{"api.example.com"}, 1024)
	expectReason(t, err, fetchReasonDial)
	dialContextFn = func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	timeoutCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	_, err = safeHTTPFetch(timeoutCtx, []byte(`{"url":"https://api.example.com/x"}`), []string{"api.example.com"}, 1024)
	expectReason(t, err, fetchReasonTimeout)

	// 双栈解析优先 IPv4，同时 TLS 错误分类为 tls_failed。
	var firstDial string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/large" {
			_, _ = w.Write([]byte(strings.Repeat("a", 2048)))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	cert, roots := testCertificate(t, "api.example.com")
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	testRootCAs = roots
	lookupIPAddrFn = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: parseIPHelper(t, "2606:4700:4700::1111")}, {IP: parseIPHelper(t, "93.184.216.34")}}, nil
	}
	dialContextFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if firstDial == "" {
			firstDial = addr
		}
		if strings.HasPrefix(addr, "[") {
			return nil, errors.New("no ipv6 route")
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	resp, err := safeHTTPFetch(context.Background(), []byte(`{"url":"https://api.example.com/ok"}`), []string{"api.example.com"}, 4096)
	if err != nil || resp.Status != 200 {
		t.Fatalf("双栈 IPv4 优先请求失败: resp=%#v err=%v", resp, err)
	}
	if !strings.HasPrefix(firstDial, "93.184.216.34:") {
		t.Fatalf("首个拨号地址应为 IPv4: %q", firstDial)
	}
	_, err = safeHTTPFetch(context.Background(), []byte(`{"url":"https://api.example.com/large"}`), []string{"api.example.com"}, 1024)
	expectReason(t, err, fetchReasonResponseTooLarge)

	// TLS 握手证书域名不匹配分类为 tls_failed。
	wrongCert, wrongRoots := testCertificate(t, "other.example")
	badTLS := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	badTLS.TLS = &tls.Config{Certificates: []tls.Certificate{wrongCert}, MinVersion: tls.VersionTLS12}
	badTLS.StartTLS()
	defer badTLS.Close()
	testRootCAs = wrongRoots
	dialContextFn = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, badTLS.Listener.Addr().String())
	}
	_, err = safeHTTPFetch(context.Background(), []byte(`{"url":"https://api.example.com/ok"}`), []string{"api.example.com"}, 1024)
	expectReason(t, err, fetchReasonTLS)
}
