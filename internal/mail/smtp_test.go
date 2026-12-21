package mail

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// 明显仅用于本机单元测试的伪造凭据与收件人，不是真实账号或授权码。
const (
	testSMTPFrom      = "sender@example.test"
	testSMTPTo        = "recipient@example.test"
	testSMTPPassword  = "smtp-test-only-dummy-auth-code"
	testSMTPFromName  = "测试发件人 ~*+"
	testSMTPClientNow = "Fri, 02 Jan 2026 03:04:05 +0000"
)

type testTLSMaterial struct {
	server *tls.Config
	roots  *x509.CertPool
}

func newTestTLSMaterial(t *testing.T) *testTLSMaterial {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成测试密钥失败：%v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "myblog smtp loopback test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("生成测试证书失败：%v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("解析测试证书失败：%v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return &testTLSMaterial{
		server: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		},
		roots: roots,
	}
}

type fakeSMTPConfig struct {
	implicitTLS       bool
	advertiseStartTLS bool
	startTLSCode      string
	startTLSMessage   string
	advertiseAuth     []string
	ehloReply         string
	username          string
	password          string
	rejectMail        string
	rejectRcpt        string
	rejectData        string
	rejectBody        string
	echoAuthFailure   bool
	stallGreeting     bool
	stallAfterData    bool
}

type smtpWireEvent struct {
	command string
	tls     bool
}

type fakeSMTPState struct {
	events        []smtpWireEvent
	connections   int
	authOK        bool
	authMechanism string
	mailFrom      string
	rcptTo        string
	data          string
	dataMessages  []string
	dataReceived  bool
}

type fakeSMTPServer struct {
	t         *testing.T
	cfg       fakeSMTPConfig
	material  *testTLSMaterial
	listener  net.Listener
	port      int
	mu        sync.Mutex
	state     fakeSMTPState
	conns     map[net.Conn]struct{}
	stop      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func startFakeSMTP(t *testing.T, cfg fakeSMTPConfig, material *testTLSMaterial) *fakeSMTPServer {
	t.Helper()
	if cfg.implicitTLS && material == nil {
		t.Fatal("隐式 TLS 测试服务器需要证书材料")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听回环端口失败：%v", err)
	}
	server := &fakeSMTPServer{
		t:        t,
		cfg:      cfg,
		material: material,
		listener: listener,
		port:     listener.Addr().(*net.TCPAddr).Port,
		conns:    make(map[net.Conn]struct{}),
		stop:     make(chan struct{}),
	}
	server.wg.Add(1)
	go server.acceptLoop()
	t.Cleanup(server.Close)
	return server
}

func (s *fakeSMTPServer) Close() {
	s.closeOnce.Do(func() {
		close(s.stop)
		_ = s.listener.Close()
		s.mu.Lock()
		for conn := range s.conns {
			_ = conn.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
}

func (s *fakeSMTPServer) acceptLoop() {
	defer s.wg.Done()
	for {
		raw, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.state.connections++
		s.conns[raw] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(raw)
		}()
	}
}

func (s *fakeSMTPServer) record(command string, tlsActive bool) {
	s.mu.Lock()
	s.state.events = append(s.state.events, smtpWireEvent{command: command, tls: tlsActive})
	s.mu.Unlock()
}

func (s *fakeSMTPServer) setAuthOK(mechanism string) {
	s.mu.Lock()
	s.state.authOK = true
	s.state.authMechanism = mechanism
	s.mu.Unlock()
}

func (s *fakeSMTPServer) setMailFrom(from string) {
	s.mu.Lock()
	s.state.mailFrom = from
	s.mu.Unlock()
}

func (s *fakeSMTPServer) setRcptTo(to string) {
	s.mu.Lock()
	s.state.rcptTo = to
	s.mu.Unlock()
}

func (s *fakeSMTPServer) setData(data string) {
	s.mu.Lock()
	s.state.data = data
	s.state.dataMessages = append(s.state.dataMessages, data)
	s.state.dataReceived = true
	s.mu.Unlock()
}

func (s *fakeSMTPServer) snapshot() fakeSMTPState {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.state
	state.events = append([]smtpWireEvent(nil), s.state.events...)
	state.dataMessages = append([]string(nil), s.state.dataMessages...)
	return state
}

func (s *fakeSMTPServer) waitForEvent(t *testing.T, command string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		state := s.snapshot()
		for _, event := range state.events {
			if event.command == command {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待 SMTP 事件 %q 超时，当前事件：%#v", command, state.events)
		}
		time.Sleep(time.Millisecond)
	}
}

func (s *fakeSMTPServer) handle(raw net.Conn) {
	defer raw.Close()
	defer func() {
		s.mu.Lock()
		delete(s.conns, raw)
		s.mu.Unlock()
	}()
	if s.cfg.stallGreeting {
		select {
		case <-s.stop:
		case <-time.After(30 * time.Second):
		}
		return
	}

	var conn net.Conn = raw
	tlsActive := false
	if s.cfg.implicitTLS {
		tlsConn := tls.Server(raw, s.material.server)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		conn = tlsConn
		tlsActive = true
	}
	reader := bufio.NewReader(conn)
	writeLine := func(line string) error {
		_, err := io.WriteString(conn, line+"\r\n")
		return err
	}

	if err := writeLine("220 localhost ESMTP myblog-test"); err != nil {
		return
	}
	for {
		line, err := readCRLFLine(reader)
		if err != nil {
			return
		}
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "EHLO"):
			s.record(line, tlsActive)
			if s.cfg.ehloReply != "" {
				if err := writeLine(s.cfg.ehloReply); err != nil {
					return
				}
				continue
			}
			capabilities := []string{"localhost Hello"}
			if s.cfg.advertiseStartTLS && !tlsActive && s.material != nil {
				capabilities = append(capabilities, "STARTTLS")
			}
			if len(s.cfg.advertiseAuth) > 0 {
				capabilities = append(capabilities, "AUTH "+strings.Join(s.cfg.advertiseAuth, " "))
			}
			capabilities = append(capabilities, "HELP")
			for i, capability := range capabilities {
				separator := "-"
				if i == len(capabilities)-1 {
					separator = " "
				}
				if err := writeLine("250" + separator + capability); err != nil {
					return
				}
			}
		case strings.HasPrefix(upper, "HELO"):
			s.record(line, tlsActive)
			if err := writeLine("250 localhost"); err != nil {
				return
			}
		case upper == "STARTTLS":
			s.record("STARTTLS", tlsActive)
			if !s.cfg.advertiseStartTLS || tlsActive || s.material == nil {
				if err := writeLine("454 4.7.0 STARTTLS not available"); err != nil {
					return
				}
				continue
			}
			if s.cfg.startTLSCode != "" && s.cfg.startTLSCode != "220" {
				message := s.cfg.startTLSMessage
				if message == "" {
					message = "4.7.0 TLS not available"
				}
				if err := writeLine(s.cfg.startTLSCode + " " + message); err != nil {
					return
				}
				continue
			}
			if err := writeLine("220 2.0.0 Ready to start TLS"); err != nil {
				return
			}
			tlsConn := tls.Server(raw, s.material.server)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			reader = bufio.NewReader(tlsConn)
			tlsActive = true
		case strings.HasPrefix(upper, "AUTH LOGIN"):
			s.record("AUTH LOGIN", tlsActive)
			if !mechanismAdvertised(s.cfg.advertiseAuth, "LOGIN") {
				if err := writeLine("504 5.5.4 Unrecognized authentication type"); err != nil {
					return
				}
				continue
			}
			if err := writeLine("334 VXNlcm5hbWU6"); err != nil {
				return
			}
			userLine, err := readCRLFLine(reader)
			if err != nil {
				return
			}
			s.record("<auth-user>", tlsActive)
			if err := writeLine("334 UGFzc3dvcmQ6"); err != nil {
				return
			}
			passLine, err := readCRLFLine(reader)
			if err != nil {
				return
			}
			s.record("<auth-secret>", tlsActive)
			userBytes, userErr := base64.StdEncoding.DecodeString(userLine)
			passBytes, passErr := base64.StdEncoding.DecodeString(passLine)
			if userErr != nil || passErr != nil || string(userBytes) != s.cfg.username || string(passBytes) != s.cfg.password {
				reply := "535 5.7.8 Authentication failed"
				if s.cfg.echoAuthFailure {
					reply = "535 5.7.8 auth failed user=" + string(userBytes) + " pass=" + string(passBytes) + " b64=" + passLine
				}
				if err := writeLine(reply); err != nil {
					return
				}
				continue
			}
			s.setAuthOK("LOGIN")
			if err := writeLine("235 2.7.0 Authentication successful"); err != nil {
				return
			}
		case strings.HasPrefix(upper, "AUTH PLAIN"):
			s.record("AUTH PLAIN", tlsActive)
			if !mechanismAdvertised(s.cfg.advertiseAuth, "PLAIN") {
				if err := writeLine("504 5.5.4 Unrecognized authentication type"); err != nil {
					return
				}
				continue
			}
			token := strings.TrimSpace(line[len("AUTH PLAIN"):])
			if token == "" {
				if err := writeLine("334 "); err != nil {
					return
				}
				token, err = readCRLFLine(reader)
				if err != nil {
					return
				}
			}
			decoded, decodeErr := base64.StdEncoding.DecodeString(token)
			parts := strings.Split(string(decoded), "\x00")
			valid := decodeErr == nil && len(parts) == 3 && parts[1] == s.cfg.username && parts[2] == s.cfg.password
			if !valid {
				reply := "535 5.7.8 Authentication failed"
				if s.cfg.echoAuthFailure {
					reply = "535 5.7.8 auth failed token=" + token
				}
				if err := writeLine(reply); err != nil {
					return
				}
				continue
			}
			s.setAuthOK("PLAIN")
			if err := writeLine("235 2.7.0 Authentication successful"); err != nil {
				return
			}
		case strings.HasPrefix(upper, "MAIL FROM:"):
			s.record(line, tlsActive)
			s.setMailFrom(extractAngleAddress(line))
			if s.cfg.rejectMail != "" {
				if err := writeLine(s.cfg.rejectMail); err != nil {
					return
				}
				continue
			}
			if err := writeLine("250 2.1.0 OK"); err != nil {
				return
			}
		case strings.HasPrefix(upper, "RCPT TO:"):
			s.record(line, tlsActive)
			s.setRcptTo(extractAngleAddress(line))
			if s.cfg.rejectRcpt != "" {
				if err := writeLine(s.cfg.rejectRcpt); err != nil {
					return
				}
				continue
			}
			if err := writeLine("250 2.1.5 OK"); err != nil {
				return
			}
		case upper == "DATA":
			s.record("DATA", tlsActive)
			if s.cfg.rejectData != "" {
				if err := writeLine(s.cfg.rejectData); err != nil {
					return
				}
				continue
			}
			if err := writeLine("354 End data with <CR><LF>.<CR><LF>"); err != nil {
				return
			}
			var dataBuf strings.Builder
			for {
				dataLine, err := readCRLFLine(reader)
				if err != nil {
					return
				}
				if dataLine == "." {
					break
				}
				if strings.HasPrefix(dataLine, "..") {
					dataLine = dataLine[1:]
				}
				dataBuf.WriteString(dataLine)
				dataBuf.WriteString("\r\n")
			}
			s.setData(dataBuf.String())
			if s.cfg.stallAfterData {
				<-s.stop
				return
			}
			if s.cfg.rejectBody != "" {
				if err := writeLine(s.cfg.rejectBody); err != nil {
					return
				}
				continue
			}
			if err := writeLine("250 2.0.0 OK queued as test"); err != nil {
				return
			}
		case upper == "QUIT":
			s.record("QUIT", tlsActive)
			_ = writeLine("221 2.0.0 Bye")
			return
		default:
			s.record("UNKNOWN", tlsActive)
			if err := writeLine("500 5.5.1 Command unrecognized"); err != nil {
				return
			}
		}
	}
}

func readCRLFLine(reader *bufio.Reader) (string, error) {
	line, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	return line, nil
}

func mechanismAdvertised(mechanisms []string, wanted string) bool {
	for _, mechanism := range mechanisms {
		if strings.EqualFold(mechanism, wanted) {
			return true
		}
	}
	return false
}

func extractAngleAddress(command string) string {
	start := strings.Index(command, "<")
	end := strings.Index(command, ">")
	if start < 0 || end <= start {
		return ""
	}
	return command[start+1 : end]
}

func baseConfig(server *fakeSMTPServer) Config {
	return Config{
		Host:       "127.0.0.1",
		Port:       server.port,
		Encryption: EncryptionNone,
		Username:   testSMTPFrom,
		Password:   testSMTPPassword,
		FromName:   testSMTPFromName,
		Timeout:    3 * time.Second,
	}
}

func fixedNow() time.Time {
	return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
}

func TestNewValidation(t *testing.T) {
	material := newTestTLSMaterial(t)
	valid := func() Config {
		return Config{
			Host:       "127.0.0.1",
			Port:       2525,
			Encryption: EncryptionNone,
			Username:   testSMTPFrom,
			Password:   testSMTPPassword,
			FromName:   testSMTPFromName,
			Timeout:    time.Second,
		}
	}
	if _, err := New(valid()); err != nil {
		t.Fatalf("有效配置被拒绝：%v", err)
	}
	// 与 PHP 一致，可用独立发件地址覆盖信封与头部发件人；FromName 允许为空。
	noAuth := Config{Host: "localhost", Port: 25, Encryption: EncryptionNone, FromAddress: testSMTPFrom, FromName: ""}
	if _, err := New(noAuth); err != nil {
		t.Fatalf("无认证发件配置被拒绝：%v", err)
	}
	withTLS := valid()
	withTLS.TLSConfig = &tls.Config{RootCAs: material.roots}
	if _, err := New(withTLS); err != nil {
		t.Fatalf("带 RootCAs 的配置被拒绝：%v", err)
	}
	weakTLS := valid()
	weakTLS.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS10, RootCAs: material.roots}
	clamped, err := New(weakTLS)
	if err != nil {
		t.Fatalf("低于 TLS1.2 的配置应被提升而不是拒绝：%v", err)
	}
	if clamped.tlsConfig.MinVersion < tls.VersionTLS12 {
		t.Fatalf("MinVersion 被降级为 %#x，必须不低于 TLS1.2", clamped.tlsConfig.MinVersion)
	}

	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"空主机", func(c *Config) { c.Host = "" }},
		{"主机含空白", func(c *Config) { c.Host = "smtp example.test" }},
		{"主机含控制字符", func(c *Config) { c.Host = "smtp.example.test\r\nAUTH" }},
		{"主机含协议", func(c *Config) { c.Host = "https://smtp.example.test" }},
		{"主机端口混写", func(c *Config) { c.Host = "smtp.example.test:465" }},
		{"端口为零", func(c *Config) { c.Port = 0 }},
		{"端口越界", func(c *Config) { c.Port = 65536 }},
		{"端口为负", func(c *Config) { c.Port = -1 }},
		{"未知加密方式", func(c *Config) { c.Encryption = "starttls" }},
		{"空加密方式", func(c *Config) { c.Encryption = "" }},
		{"负超时", func(c *Config) { c.Timeout = -time.Second }},
		{"用户名非邮箱", func(c *Config) { c.Username = "not-an-email" }},
		{"用户名含换行", func(c *Config) { c.Username = "sender@example.test\r\nAUTH" }},
		{"有密码无用户名", func(c *Config) { c.Username = "" }},
		{"发件地址非法", func(c *Config) { c.FromAddress = "sender@example.test\r\nBcc: evil@example.test" }},
		{"发件人名称 CRLF 注入", func(c *Config) { c.FromName = "发件人\r\nBcc: evil@example.test" }},
		{"发件人名称换行符", func(c *Config) { c.FromName = "发件人\nBcc: evil@example.test" }},
		{"发件人名称 NUL", func(c *Config) { c.FromName = "发件人\x00evil" }},
		{"发件人名称非法 UTF-8", func(c *Config) { c.FromName = string([]byte{0xff, 0xfe}) }},
		{"发件人名称 Unicode 行分隔符", func(c *Config) { c.FromName = "发件人\u2028Bcc" }},
		{"缺少发件地址", func(c *Config) { c.Username = ""; c.Password = "" }},
		{"TLS 跳过校验", func(c *Config) { c.TLSConfig = &tls.Config{InsecureSkipVerify: true} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid()
			tc.mutate(&cfg)
			if _, err := New(cfg); err == nil {
				t.Fatal("非法配置应被拒绝")
			} else if strings.Contains(err.Error(), testSMTPPassword) || strings.Contains(err.Error(), "Bcc") {
				t.Fatalf("配置错误泄露了敏感值：%v", err)
			}
		})
	}
}

func TestClientFormattingRedactsSecrets(t *testing.T) {
	client, err := New(Config{
		Host:       "smtp.example.test",
		Port:       587,
		Encryption: EncryptionTLS,
		Username:   testSMTPFrom,
		Password:   testSMTPPassword,
		FromName:   testSMTPFromName,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		out := fmt.Sprintf(format, client)
		for _, forbidden := range []string{testSMTPPassword, testSMTPFrom, base64.StdEncoding.EncodeToString([]byte(testSMTPPassword))} {
			if strings.Contains(out, forbidden) {
				t.Fatalf("格式化 %s 泄露敏感值 %q：%s", format, forbidden, out)
			}
		}
		if !strings.Contains(out, "smtp.example.test") {
			t.Errorf("格式化 %s 丢失主机摘要：%s", format, out)
		}
	}
	var nilClient *Client
	if out := fmt.Sprintf("%v", nilClient); !strings.Contains(out, "nil") {
		t.Errorf("nil 客户端摘要异常：%s", out)
	}
}

func TestSendPlainAuthLoginAndMIME(t *testing.T) {
	server := startFakeSMTP(t, fakeSMTPConfig{
		advertiseAuth: []string{"LOGIN", "PLAIN"},
		username:      testSMTPFrom,
		password:      testSMTPPassword,
	}, nil)
	client, err := New(baseConfig(server))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	client.now = fixedNow
	subject := "验证码通知：咕噜 123456 ~*+"
	body := "您好，主人：\r\n.首行点号\r\n..双点开头\r\n这是最后一行。\r\n"
	if err := client.Send(context.Background(), testSMTPTo, subject, body); err != nil {
		t.Fatalf("Send: %v", err)
	}
	server.waitForEvent(t, "QUIT")
	state := server.snapshot()
	if state.connections != 1 {
		t.Errorf("connections = %d, want 1", state.connections)
	}
	if !state.authOK || state.authMechanism != "LOGIN" {
		t.Errorf("认证结果异常：ok=%v mechanism=%q", state.authOK, state.authMechanism)
	}
	if state.mailFrom != testSMTPFrom || state.rcptTo != testSMTPTo {
		t.Errorf("信封地址异常：from=%q to=%q", state.mailFrom, state.rcptTo)
	}
	if !state.dataReceived {
		t.Fatal("服务器未收到 DATA 正文")
	}
	var commands []string
	for _, event := range state.events {
		commands = append(commands, event.command)
	}
	wantPrefix := []string{"EHLO ", "AUTH LOGIN", "<auth-user>", "<auth-secret>", "MAIL FROM:<" + testSMTPFrom + ">", "RCPT TO:<" + testSMTPTo + ">", "DATA", "QUIT"}
	if len(commands) != len(wantPrefix) {
		t.Fatalf("事件序列 = %#v, want %#v", commands, wantPrefix)
	}
	for i, want := range wantPrefix {
		got := commands[i]
		if strings.HasSuffix(want, " ") {
			if !strings.HasPrefix(got, want) || len(got) <= len(want) {
				t.Errorf("事件[%d] = %q, want prefix %q", i, got, want)
			}
			continue
		}
		if got != want {
			t.Errorf("事件[%d] = %q, want %q", i, got, want)
		}
	}

	headers, encodedBody, ok := strings.Cut(state.data, "\r\n\r\n")
	if !ok {
		t.Fatalf("DATA 缺少头部/正文分隔：%q", state.data)
	}
	wantHeaders := "Date: " + testSMTPClientNow + "\r\n" +
		"From: =?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(testSMTPFromName)) + "?= <" + testSMTPFrom + ">\r\n" +
		"To: <" + testSMTPTo + ">\r\n" +
		"Subject: =?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(subject)) + "?=\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n" +
		"Content-Transfer-Encoding: base64"
	if headers != wantHeaders {
		t.Fatalf("头部与 PHP 实现不一致\ngot:\n%s\nwant:\n%s", headers, wantHeaders)
	}
	if strings.Contains(headers, subject) || strings.Contains(headers, testSMTPFromName) {
		t.Fatal("UTF-8 头部不应直接出现原始非 ASCII 文本")
	}
	lines := strings.Split(strings.TrimRight(encodedBody, "\r\n"), "\r\n")
	if len(lines) < 2 {
		t.Fatalf("正文 base64 行数过少：%q", encodedBody)
	}
	for i, line := range lines {
		if len(line) > mimeBase64LineBytes {
			t.Errorf("base64 行 %d 超长：%d", i, len(line))
		}
		if i < len(lines)-1 && len(line) != mimeBase64LineBytes {
			t.Errorf("非末尾 base64 行 %d 长度 = %d，want %d", i, len(line), mimeBase64LineBytes)
		}
	}
	// 移除每行折行后解码，验证正文逐字节一致（MIME base64 换行不属于正文）。
	decoded, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(strings.TrimRight(encodedBody, "\r\n"), "\r\n", ""))
	if err != nil {
		t.Fatalf("正文 base64 解码失败：%v", err)
	}
	if string(decoded) != body {
		t.Fatalf("正文不一致：got %q want %q", string(decoded), body)
	}
}

func TestSendImplicitTLS(t *testing.T) {
	material := newTestTLSMaterial(t)
	server := startFakeSMTP(t, fakeSMTPConfig{
		implicitTLS:   true,
		advertiseAuth: []string{"LOGIN"},
		username:      testSMTPFrom,
		password:      testSMTPPassword,
	}, material)
	cfg := baseConfig(server)
	cfg.Encryption = EncryptionSSL
	cfg.TLSConfig = &tls.Config{RootCAs: material.roots}
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	client.now = fixedNow
	body := "implicit TLS body\nsecond line"
	if err := client.Send(context.Background(), testSMTPTo, "SSL 主题", body); err != nil {
		t.Fatalf("Send: %v", err)
	}
	server.waitForEvent(t, "QUIT")
	state := server.snapshot()
	if !state.authOK || state.authMechanism != "LOGIN" {
		t.Fatalf("认证未完成：%#v", state)
	}
	if !state.dataReceived {
		t.Fatal("未收到正文")
	}
	for i, event := range state.events {
		if !event.tls {
			t.Errorf("隐式 TLS 下事件[%d] %q 标记为非 TLS", i, event.command)
		}
	}
	if len(state.events) < 3 || !strings.HasPrefix(state.events[0].command, "EHLO ") {
		t.Fatalf("事件序列异常：%#v", state.events)
	}
	_, encodedBody, ok := strings.Cut(state.data, "\r\n\r\n")
	if !ok {
		t.Fatalf("DATA 结构异常：%q", state.data)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(strings.TrimRight(encodedBody, "\r\n"), "\r\n", ""))
	if err != nil || string(decoded) != body {
		t.Fatalf("正文解码异常：%q err=%v", string(decoded), err)
	}
}

func TestSendSTARTTLS(t *testing.T) {
	material := newTestTLSMaterial(t)
	server := startFakeSMTP(t, fakeSMTPConfig{
		advertiseStartTLS: true,
		// 故意在明文阶段就声明 AUTH，验证客户端仍先完成 STARTTLS 再认证。
		advertiseAuth: []string{"LOGIN", "PLAIN"},
		username:      testSMTPFrom,
		password:      testSMTPPassword,
	}, material)
	cfg := baseConfig(server)
	cfg.Encryption = EncryptionTLS
	cfg.TLSConfig = &tls.Config{RootCAs: material.roots}
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	client.now = fixedNow
	if err := client.Send(context.Background(), testSMTPTo, "STARTTLS 主题", "STARTTLS 正文"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	server.waitForEvent(t, "QUIT")
	state := server.snapshot()
	if !state.authOK || state.authMechanism != "LOGIN" || !state.dataReceived {
		t.Fatalf("STARTTLS 会话未完成：%#v", state)
	}
	want := []struct {
		prefix string
		tls    bool
	}{
		{"EHLO ", false},
		{"STARTTLS", false},
		{"EHLO ", true},
		{"AUTH LOGIN", true},
		{"<auth-user>", true},
		{"<auth-secret>", true},
		{"MAIL FROM:<" + testSMTPFrom + ">", true},
		{"RCPT TO:<" + testSMTPTo + ">", true},
		{"DATA", true},
		{"QUIT", true},
	}
	if len(state.events) != len(want) {
		t.Fatalf("事件数量 = %d：%#v", len(state.events), state.events)
	}
	for i, expected := range want {
		event := state.events[i]
		matches := event.command == expected.prefix
		if strings.HasSuffix(expected.prefix, " ") {
			matches = strings.HasPrefix(event.command, expected.prefix)
		}
		if !matches || event.tls != expected.tls {
			t.Errorf("事件[%d] = %+v, want command %q tls=%v", i, event, expected.prefix, expected.tls)
		}
		if strings.HasPrefix(event.command, "AUTH") && !event.tls {
			t.Errorf("AUTH 在 TLS 前发送：%#v", state.events)
		}
	}
}

func TestSendSTARTTLSRequiresAdvertisement(t *testing.T) {
	material := newTestTLSMaterial(t)
	server := startFakeSMTP(t, fakeSMTPConfig{
		advertiseStartTLS: false,
		advertiseAuth:     []string{"LOGIN"},
		username:          testSMTPFrom,
		password:          testSMTPPassword,
	}, material)
	cfg := baseConfig(server)
	cfg.Encryption = EncryptionTLS
	cfg.TLSConfig = &tls.Config{RootCAs: material.roots}
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = client.Send(context.Background(), testSMTPTo, "主题", "正文")
	if err == nil {
		t.Fatal("服务器未声明 STARTTLS 时应拒绝发送")
	}
	if !strings.Contains(err.Error(), "STARTTLS") || !strings.Contains(err.Error(), "未声明") {
		t.Fatalf("错误未说明缺少 STARTTLS 声明：%v", err)
	}
	assertNoSecretsInError(t, err)
	state := server.snapshot()
	if state.authOK || state.dataReceived {
		t.Fatalf("不应完成认证或发信：%#v", state)
	}
	for _, event := range state.events {
		if event.command == "STARTTLS" || strings.HasPrefix(event.command, "AUTH") || event.command == "<auth-secret>" || strings.HasPrefix(event.command, "MAIL FROM") {
			t.Fatalf("未声明 STARTTLS 时不应发送 %q：%#v", event.command, state.events)
		}
	}
}

func TestSendSTARTTLSRejectedAndNoAuthFallback(t *testing.T) {
	material := newTestTLSMaterial(t)
	server := startFakeSMTP(t, fakeSMTPConfig{
		advertiseStartTLS: true,
		startTLSCode:      "454",
		startTLSMessage:   "4.7.0 TLS not available",
		advertiseAuth:     []string{"LOGIN"},
		username:          testSMTPFrom,
		password:          testSMTPPassword,
	}, material)
	cfg := baseConfig(server)
	cfg.Encryption = EncryptionTLS
	cfg.TLSConfig = &tls.Config{RootCAs: material.roots}
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = client.Send(context.Background(), testSMTPTo, "主题", "正文")
	if err == nil {
		t.Fatal("STARTTLS 被拒绝时应返回错误")
	}
	if !strings.Contains(err.Error(), "STARTTLS") || !strings.Contains(err.Error(), "454") {
		t.Fatalf("错误未包含 STARTTLS/454：%v", err)
	}
	assertNoSecretsInError(t, err)
	state := server.snapshot()
	if state.authOK || state.dataReceived {
		t.Fatalf("STARTTLS 拒绝后不应认证或发信：%#v", state)
	}
	for _, event := range state.events {
		if strings.HasPrefix(event.command, "AUTH") || event.command == "<auth-secret>" || strings.HasPrefix(event.command, "MAIL FROM") {
			t.Fatalf("STARTTLS 被拒后不应发送 %q：%#v", event.command, state.events)
		}
	}
}

func TestTLSRejectsUntrustedAndMismatchedCertificates(t *testing.T) {
	assertNoAuthEvents := func(t *testing.T, state fakeSMTPState) {
		t.Helper()
		if state.authOK || state.dataReceived {
			t.Fatalf("TLS 校验失败后仍认证或发信：%#v", state)
		}
		for _, event := range state.events {
			if strings.HasPrefix(event.command, "AUTH") || event.command == "<auth-user>" || event.command == "<auth-secret>" {
				t.Fatalf("TLS 校验失败后仍发送认证命令：%#v", state.events)
			}
		}
	}

	t.Run("隐式 TLS 不信任自签证书", func(t *testing.T) {
		material := newTestTLSMaterial(t)
		server := startFakeSMTP(t, fakeSMTPConfig{
			implicitTLS:   true,
			advertiseAuth: []string{"LOGIN"},
			username:      testSMTPFrom,
			password:      testSMTPPassword,
		}, material)
		cfg := baseConfig(server)
		cfg.Encryption = EncryptionSSL
		// 不注入 RootCAs：必须走系统根证书并拒绝自签服务器。
		client, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		err = client.Send(context.Background(), testSMTPTo, "主题", "正文")
		if err == nil {
			t.Fatal("自签证书应校验失败")
		}
		if !strings.Contains(err.Error(), "TLS") {
			t.Fatalf("错误未体现 TLS 握手失败：%v", err)
		}
		assertNoSecretsInError(t, err)
		assertNoAuthEvents(t, server.snapshot())
	})

	t.Run("STARTTLS 不信任自签证书", func(t *testing.T) {
		material := newTestTLSMaterial(t)
		server := startFakeSMTP(t, fakeSMTPConfig{
			advertiseStartTLS: true,
			advertiseAuth:     []string{"LOGIN"},
			username:          testSMTPFrom,
			password:          testSMTPPassword,
		}, material)
		cfg := baseConfig(server)
		cfg.Encryption = EncryptionTLS
		// 不注入 RootCAs：升级后的握手必须校验证书链。
		client, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		err = client.Send(context.Background(), testSMTPTo, "主题", "正文")
		if err == nil {
			t.Fatal("自签证书应校验失败")
		}
		if !strings.Contains(err.Error(), "TLS") {
			t.Fatalf("错误未体现 TLS 握手失败：%v", err)
		}
		assertNoSecretsInError(t, err)
		assertNoAuthEvents(t, server.snapshot())
	})

	t.Run("主机名不匹配", func(t *testing.T) {
		material := newTestTLSMaterial(t)
		server := startFakeSMTP(t, fakeSMTPConfig{
			implicitTLS:   true,
			advertiseAuth: []string{"LOGIN"},
			username:      testSMTPFrom,
			password:      testSMTPPassword,
		}, material)
		cfg := baseConfig(server)
		cfg.Encryption = EncryptionSSL
		cfg.TLSConfig = &tls.Config{RootCAs: material.roots, ServerName: "wrong-name.example.test"}
		client, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		err = client.Send(context.Background(), testSMTPTo, "主题", "正文")
		if err == nil {
			t.Fatal("主机名不匹配应校验失败")
		}
		if !strings.Contains(err.Error(), "TLS") {
			t.Fatalf("错误未体现 TLS 握手失败：%v", err)
		}
		assertNoSecretsInError(t, err)
		assertNoAuthEvents(t, server.snapshot())
	})
}

func TestAuthPlainFallback(t *testing.T) {
	server := startFakeSMTP(t, fakeSMTPConfig{
		advertiseAuth: []string{"PLAIN"},
		username:      testSMTPFrom,
		password:      testSMTPPassword,
	}, nil)
	client, err := New(baseConfig(server))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := client.Send(context.Background(), testSMTPTo, "PLAIN 主题", "PLAIN 正文"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	server.waitForEvent(t, "QUIT")
	state := server.snapshot()
	if !state.authOK || state.authMechanism != "PLAIN" || !state.dataReceived {
		t.Fatalf("AUTH PLAIN 回退失败：%#v", state)
	}
	sawPlain := false
	for _, event := range state.events {
		if event.command == "AUTH PLAIN" {
			sawPlain = true
		}
		if event.command == "<auth-user>" || event.command == "<auth-secret>" {
			t.Errorf("PLAIN 不应走 LOGIN 交互：%#v", state.events)
		}
	}
	if !sawPlain {
		t.Fatalf("未使用 AUTH PLAIN：%#v", state.events)
	}
}

func TestAuthNoMechanismRejected(t *testing.T) {
	server := startFakeSMTP(t, fakeSMTPConfig{
		username: testSMTPFrom,
		password: testSMTPPassword,
	}, nil)
	client, err := New(baseConfig(server))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = client.Send(context.Background(), testSMTPTo, "主题", "正文")
	if err == nil {
		t.Fatal("服务器未声明 AUTH 机制时应返回错误")
	}
	if !strings.Contains(err.Error(), "AUTH") {
		t.Fatalf("错误未说明缺少 AUTH：%v", err)
	}
	assertNoSecretsInError(t, err)
	state := server.snapshot()
	if state.authOK || state.dataReceived {
		t.Fatalf("不应认证或发信：%#v", state)
	}
	for _, event := range state.events {
		if strings.HasPrefix(event.command, "AUTH") || strings.HasPrefix(event.command, "MAIL FROM") || event.command == "<auth-user>" || event.command == "<auth-secret>" {
			t.Fatalf("未声明机制时不应发送 %q：%#v", event.command, state.events)
		}
	}
}

func TestAuthLoginEmptyPassword(t *testing.T) {
	server := startFakeSMTP(t, fakeSMTPConfig{
		advertiseAuth: []string{"LOGIN"},
		username:      testSMTPFrom,
		password:      "",
	}, nil)
	cfg := baseConfig(server)
	cfg.Password = ""
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := client.Send(context.Background(), testSMTPTo, "空授权码主题", "空授权码正文"); err != nil {
		t.Fatalf("空授权码 AUTH LOGIN 失败：%v", err)
	}
	server.waitForEvent(t, "QUIT")
	state := server.snapshot()
	if !state.authOK || state.authMechanism != "LOGIN" || !state.dataReceived {
		t.Fatalf("空授权码认证未完成：%#v", state)
	}
}

func TestHELOFallbackWithoutAuth(t *testing.T) {
	server := startFakeSMTP(t, fakeSMTPConfig{
		ehloReply: "502 5.5.1 EHLO not implemented",
	}, nil)
	cfg := baseConfig(server)
	cfg.Username = ""
	cfg.Password = ""
	cfg.FromAddress = testSMTPFrom
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := client.Send(context.Background(), testSMTPTo, "HELO 主题", "HELO 正文"); err != nil {
		t.Fatalf("EHLO 被拒后应回退 HELO：%v", err)
	}
	server.waitForEvent(t, "QUIT")
	state := server.snapshot()
	if !state.dataReceived || state.mailFrom != testSMTPFrom || state.rcptTo != testSMTPTo {
		t.Fatalf("HELO 回退后发信失败：%#v", state)
	}
	if state.authOK {
		t.Fatal("未配置用户名不应认证")
	}
	if len(state.events) < 2 || !strings.HasPrefix(state.events[0].command, "EHLO ") || !strings.HasPrefix(state.events[1].command, "HELO ") {
		t.Fatalf("事件序列异常：%#v", state.events)
	}
}

func TestAuthFailureRedactsCredentials(t *testing.T) {
	t.Run("AUTH LOGIN", func(t *testing.T) {
		server := startFakeSMTP(t, fakeSMTPConfig{
			advertiseAuth:   []string{"LOGIN", "PLAIN"},
			username:        testSMTPFrom,
			password:        "server-only-DIFFERENT-dummy-auth-code",
			echoAuthFailure: true,
		}, nil)
		client, err := New(baseConfig(server))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		err = client.Send(context.Background(), testSMTPTo, "主题", "正文")
		if err == nil {
			t.Fatal("错误凭据应导致认证失败")
		}
		if !strings.Contains(err.Error(), "AUTH LOGIN") || !strings.Contains(err.Error(), "535") {
			t.Fatalf("错误未体现 AUTH LOGIN/535：%v", err)
		}
		assertNoSecretsInError(t, err)
		if !strings.Contains(err.Error(), redactedMarker) {
			t.Fatalf("错误未对回显凭据脱敏：%v", err)
		}
		state := server.snapshot()
		if state.authOK || state.dataReceived {
			t.Fatalf("认证失败后不应发信：%#v", state)
		}
	})
	t.Run("AUTH PLAIN", func(t *testing.T) {
		server := startFakeSMTP(t, fakeSMTPConfig{
			advertiseAuth:   []string{"PLAIN"},
			username:        testSMTPFrom,
			password:        "server-only-DIFFERENT-dummy-auth-code",
			echoAuthFailure: true,
		}, nil)
		client, err := New(baseConfig(server))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		err = client.Send(context.Background(), testSMTPTo, "主题", "正文")
		if err == nil {
			t.Fatal("错误凭据应导致认证失败")
		}
		if !strings.Contains(err.Error(), "AUTH PLAIN") || !strings.Contains(err.Error(), "535") {
			t.Fatalf("错误未体现 AUTH PLAIN/535：%v", err)
		}
		assertNoSecretsInError(t, err)
		plainToken := base64.StdEncoding.EncodeToString([]byte("\x00" + testSMTPFrom + "\x00" + testSMTPPassword))
		if strings.Contains(err.Error(), plainToken) {
			t.Fatalf("错误泄露 AUTH PLAIN 令牌：%v", err)
		}
		if !strings.Contains(err.Error(), redactedMarker) {
			t.Fatalf("错误未对回显凭据脱敏：%v", err)
		}
	})
}

func TestRcptRejectedErrorSanitized(t *testing.T) {
	encodedPassword := base64.StdEncoding.EncodeToString([]byte(testSMTPPassword))
	server := startFakeSMTP(t, fakeSMTPConfig{
		advertiseAuth: []string{"LOGIN"},
		username:      testSMTPFrom,
		password:      testSMTPPassword,
		rejectRcpt: "550 5.1.1 mailbox unavailable pass=" + testSMTPPassword + " b64=" + encodedPassword +
			" user=" + testSMTPFrom + " \x07bell\rstill-one-line",
	}, nil)
	client, err := New(baseConfig(server))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = client.Send(context.Background(), testSMTPTo, "主题", "正文")
	if err == nil {
		t.Fatal("RCPT TO 被拒应返回错误")
	}
	if !strings.Contains(err.Error(), "RCPT TO") || !strings.Contains(err.Error(), "550") || !strings.Contains(err.Error(), "mailbox unavailable") {
		t.Fatalf("错误未体现 RCPT 阶段与服务器响应：%v", err)
	}
	if !strings.Contains(err.Error(), redactedMarker) {
		t.Fatalf("服务器回显的用户名/授权码未脱敏：%v", err)
	}
	assertNoSecretsInError(t, err)
	for _, forbidden := range []string{"\x07", "\r", "\n"} {
		if strings.Contains(err.Error(), forbidden) {
			t.Fatalf("错误包含控制字符 %q：%q", forbidden, err.Error())
		}
	}
	server.waitForEvent(t, "QUIT")
	state := server.snapshot()
	if state.dataReceived {
		t.Fatal("RCPT 被拒后不应进入 DATA")
	}
	if state.mailFrom != testSMTPFrom || state.rcptTo != testSMTPTo || !state.authOK {
		t.Fatalf("会话状态异常：%#v", state)
	}
}

func TestTransmitStageErrors(t *testing.T) {
	cases := []struct {
		name      string
		cfg       fakeSMTPConfig
		wantLabel string
		wantData  bool
	}{
		{"MAIL FROM 被拒", fakeSMTPConfig{rejectMail: "550 5.1.0 sender rejected"}, "MAIL FROM", false},
		{"DATA 命令被拒", fakeSMTPConfig{rejectData: "554 5.3.0 DATA unavailable"}, "DATA", false},
		{"正文被拒", fakeSMTPConfig{rejectBody: "554 5.6.0 message content rejected"}, "DATA 正文", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.advertiseAuth = []string{"LOGIN"}
			cfg.username = testSMTPFrom
			cfg.password = testSMTPPassword
			server := startFakeSMTP(t, cfg, nil)
			client, err := New(baseConfig(server))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			err = client.Send(context.Background(), testSMTPTo, "主题", "正文")
			if err == nil {
				t.Fatal("阶段拒绝应返回错误")
			}
			if !strings.Contains(err.Error(), tc.wantLabel) {
				t.Fatalf("错误未标明阶段 %q：%v", tc.wantLabel, err)
			}
			assertNoSecretsInError(t, err)
			server.waitForEvent(t, "QUIT")
			state := server.snapshot()
			if state.dataReceived != tc.wantData {
				t.Errorf("dataReceived = %v, want %v", state.dataReceived, tc.wantData)
			}
			if !state.authOK {
				t.Errorf("应已完成认证：%#v", state)
			}
		})
	}
}

func TestSendRejectsInjectionBeforeConnecting(t *testing.T) {
	server := startFakeSMTP(t, fakeSMTPConfig{
		advertiseAuth: []string{"LOGIN"},
		username:      testSMTPFrom,
		password:      testSMTPPassword,
	}, nil)
	client, err := New(baseConfig(server))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	cases := []struct {
		name    string
		to      string
		subject string
		body    string
	}{
		{"收件人 CRLF 注入", "recipient@example.test\r\nRCPT TO:<evil@example.test>", "主题", "正文"},
		{"收件人 LF 注入", "recipient@example.test\nX-Evil: 1", "主题", "正文"},
		{"收件人 NUL", "recipient@example.test\x00", "主题", "正文"},
		{"收件人带显示名", "Recipient <recipient@example.test>", "主题", "正文"},
		{"收件人为空", "", "主题", "正文"},
		{"收件人含尖括号", "recipient@example.test>", "主题", "正文"},
		{"收件人带空白", " recipient@example.test", "主题", "正文"},
		{"主题 CRLF 注入", testSMTPTo, "hello\r\nBcc: evil@example.test", "正文"},
		{"主题 LF 注入", testSMTPTo, "hello\nSubject: injected", "正文"},
		{"主题 NUL", testSMTPTo, "hello\x00world", "正文"},
		{"主题 Unicode 行分隔符", testSMTPTo, "hello\u2028Bcc", "正文"},
		{"主题非法 UTF-8", testSMTPTo, string([]byte{0xff, 0xfe}), "正文"},
		{"正文非法 UTF-8", testSMTPTo, "主题", string([]byte{0xc3, 0x28})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := client.Send(context.Background(), tc.to, tc.subject, tc.body)
			if err == nil {
				t.Fatal("非法输入应被拒绝")
			}
			if strings.Contains(err.Error(), "evil@example.test") {
				t.Fatalf("错误回显了注入载荷：%v", err)
			}
			assertNoSecretsInError(t, err)
		})
	}
	state := server.snapshot()
	if state.connections != 0 || len(state.events) != 0 {
		t.Fatalf("输入校验失败时不应建立连接：connections=%d events=%#v", state.connections, state.events)
	}
}

func TestDotStuffAndBuildMessage(t *testing.T) {
	dotCases := map[string]string{
		"":                                  "",
		".start":                            "..start",
		"hello\r\n.world\r\n..two\r\nend":   "hello\r\n..world\r\n...two\r\nend",
		"no.dot\r\n":                        "no.dot\r\n",
		"line\n.dot\n":                      "line\n..dot\n",
		"a\r\n.\r\n.\r\n":                   "a\r\n..\r\n..\r\n",
		"trailing dot not at start no.this": "trailing dot not at start no.this",
	}
	for input, want := range dotCases {
		if got := dotStuff(input); got != want {
			t.Errorf("dotStuff(%q) = %q, want %q", input, got, want)
		}
	}

	fromName := "发件人 咕噜"
	subject := "主题：验证码 123456 ~*+"
	body := "第一行\r\n.点开头的正文\r\n" + strings.Repeat("长正文需要折行处理。", 20) + "\r\n末尾"
	date := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	message := buildMessage(fromName, testSMTPFrom, testSMTPTo, subject, body, date)
	headers, encodedBody, ok := strings.Cut(message, "\r\n\r\n")
	if !ok {
		t.Fatalf("消息缺少头部/正文分隔：%q", message)
	}
	wantHeaders := "Date: " + testSMTPClientNow + "\r\n" +
		"From: =?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(fromName)) + "?= <" + testSMTPFrom + ">\r\n" +
		"To: <" + testSMTPTo + ">\r\n" +
		"Subject: =?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(subject)) + "?=\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n" +
		"Content-Transfer-Encoding: base64"
	if headers != wantHeaders {
		t.Fatalf("头部不符：\ngot:\n%s\nwant:\n%s", headers, wantHeaders)
	}
	if strings.Contains(strings.ReplaceAll(message, "\r\n", ""), "\n") || strings.Contains(strings.ReplaceAll(message, "\r\n", ""), "\r") {
		t.Fatal("消息中存在非 CRLF 的换行")
	}
	lines := strings.Split(strings.TrimRight(encodedBody, "\r\n"), "\r\n")
	if len(lines) < 3 {
		t.Fatalf("长正文应折成多行，实际 %d 行", len(lines))
	}
	for i, line := range lines {
		if len(line) > mimeBase64LineBytes {
			t.Errorf("第 %d 行超长：%d", i, len(line))
		}
		if i < len(lines)-1 && len(line) != mimeBase64LineBytes {
			t.Errorf("第 %d 行长度 = %d，want %d", i, len(line), mimeBase64LineBytes)
		}
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(strings.TrimRight(encodedBody, "\r\n"), "\r\n", ""))
	if err != nil {
		t.Fatalf("解码失败：%v", err)
	}
	if string(decoded) != body {
		t.Fatalf("正文不一致：got %q want %q", string(decoded), body)
	}
	if !utf8.ValidString(message) {
		t.Fatal("构造的消息不是有效 UTF-8")
	}

	empty := buildMessage(fromName, testSMTPFrom, testSMTPTo, subject, "", date)
	emptyHeaders, emptyBody, ok := strings.Cut(empty, "\r\n\r\n")
	if !ok || emptyHeaders != wantHeaders || emptyBody != "" {
		t.Fatalf("空正文消息结构异常：%q", empty)
	}
}

func TestSendTimeoutAndCancellation(t *testing.T) {
	t.Run("配置读写超时", func(t *testing.T) {
		server := startFakeSMTP(t, fakeSMTPConfig{stallGreeting: true}, nil)
		cfg := baseConfig(server)
		cfg.Timeout = 120 * time.Millisecond
		client, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		started := time.Now()
		err = client.Send(context.Background(), testSMTPTo, "主题", "正文")
		elapsed := time.Since(started)
		if err == nil {
			t.Fatal("读取问候超时应返回错误")
		}
		if elapsed > 2*time.Second {
			t.Fatalf("超时返回过慢：%v", elapsed)
		}
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("错误未体现读取超时：%v", err)
			}
		}
		if !strings.Contains(err.Error(), "连接问候") {
			t.Errorf("错误未标明阶段：%v", err)
		}
		assertNoSecretsInError(t, err)
		state := server.snapshot()
		if state.connections != 1 || len(state.events) != 0 || state.authOK {
			t.Fatalf("超时应发生在问候阶段：%#v", state)
		}
	})

	t.Run("context 取消", func(t *testing.T) {
		server := startFakeSMTP(t, fakeSMTPConfig{stallGreeting: true}, nil)
		cfg := baseConfig(server)
		cfg.Timeout = 5 * time.Second
		client, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		// 预取消的 context 不应建立连接。
		preCanceled, cancelNow := context.WithCancel(context.Background())
		cancelNow()
		if err := client.Send(preCanceled, testSMTPTo, "主题", "正文"); !errors.Is(err, context.Canceled) {
			t.Fatalf("预取消错误 = %v", err)
		}
		if state := server.snapshot(); state.connections != 0 {
			t.Fatalf("预取消不应拨号：connections=%d", state.connections)
		}

		ctx, cancel := context.WithCancel(context.Background())
		timer := time.AfterFunc(80*time.Millisecond, cancel)
		defer timer.Stop()
		started := time.Now()
		err = client.Send(ctx, testSMTPTo, "主题", "正文")
		elapsed := time.Since(started)
		if err == nil {
			t.Fatal("context 取消应返回错误")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("错误未包装 context.Canceled：%v", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("取消返回过慢：%v", elapsed)
		}
		assertNoSecretsInError(t, err)
		state := server.snapshot()
		if state.authOK || state.dataReceived {
			t.Fatalf("取消后不应继续协议：%#v", state)
		}
		for _, event := range state.events {
			if event.command == "AUTH LOGIN" || event.command == "<auth-secret>" || event.command == "DATA" {
				t.Fatalf("取消后仍发送命令 %q：%#v", event.command, state.events)
			}
		}
	})

	t.Run("context 截止时间", func(t *testing.T) {
		server := startFakeSMTP(t, fakeSMTPConfig{stallGreeting: true}, nil)
		cfg := baseConfig(server)
		cfg.Timeout = 5 * time.Second
		client, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Millisecond)
		defer cancel()
		started := time.Now()
		err = client.Send(ctx, testSMTPTo, "主题", "正文")
		elapsed := time.Since(started)
		if err == nil {
			t.Fatal("context 截止时间应返回错误")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("错误未包装 context.DeadlineExceeded：%v", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("截止时间返回过慢：%v", elapsed)
		}
		assertNoSecretsInError(t, err)
	})

	t.Run("DATA 最终响应前取消", func(t *testing.T) {
		server := startFakeSMTP(t, fakeSMTPConfig{
			advertiseAuth:  []string{"LOGIN"},
			username:       testSMTPFrom,
			password:       testSMTPPassword,
			stallAfterData: true,
		}, nil)
		cfg := baseConfig(server)
		cfg.Timeout = 5 * time.Second
		client, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		started := time.Now()
		err = client.Send(ctx, testSMTPTo, "主题", "正文")
		elapsed := time.Since(started)
		if err == nil {
			t.Fatal("DATA 最终响应前取消应返回错误")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("错误未包装 context.DeadlineExceeded：%v", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("取消返回过慢：%v", elapsed)
		}
		assertNoSecretsInError(t, err)
		state := server.snapshot()
		if !state.authOK || !state.dataReceived {
			t.Fatalf("取消前应已完成认证并进入 DATA：%#v", state)
		}
	})
}

func TestSendConcurrent(t *testing.T) {
	server := startFakeSMTP(t, fakeSMTPConfig{
		advertiseAuth: []string{"LOGIN", "PLAIN"},
		username:      testSMTPFrom,
		password:      testSMTPPassword,
	}, nil)
	client, err := New(baseConfig(server))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	const sends = 4
	errs := make(chan error, sends)
	var wg sync.WaitGroup
	for i := 0; i < sends; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			errs <- client.Send(context.Background(), testSMTPTo, fmt.Sprintf("并发主题 %d", index), fmt.Sprintf("并发正文 %d", index))
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("并发 Send 失败：%v", err)
		}
	}
	state := server.snapshot()
	if state.connections != sends || len(state.dataMessages) != sends {
		t.Fatalf("并发投递数量异常：connections=%d data=%d", state.connections, len(state.dataMessages))
	}
	if !state.authOK {
		t.Fatal("并发会话均应完成认证")
	}
	seen := make(map[string]bool)
	for _, data := range state.dataMessages {
		_, encodedBody, ok := strings.Cut(data, "\r\n\r\n")
		if !ok {
			t.Fatalf("并发消息结构异常：%q", data)
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(strings.TrimRight(encodedBody, "\r\n"), "\r\n", ""))
		if err != nil {
			t.Fatalf("并发正文解码失败：%v", err)
		}
		if !strings.HasPrefix(string(decoded), "并发正文 ") {
			t.Fatalf("并发正文内容异常：%q", string(decoded))
		}
		if seen[string(decoded)] {
			t.Fatalf("同一正文重复投递：%q", string(decoded))
		}
		seen[string(decoded)] = true
	}
}

func TestParseEHLO(t *testing.T) {
	caps := parseEHLO([]string{
		"mx.example.test Hello",
		"starttls",
		"AUTH login plain",
		"AUTH=EXTERNAL GSSAPI",
		"SIZE 12340000",
	})
	if !caps.startTLS {
		t.Error("未识别 STARTTLS（应大小写不敏感）")
	}
	for _, mechanism := range []string{"LOGIN", "PLAIN", "EXTERNAL", "GSSAPI"} {
		if !caps.auth[mechanism] {
			t.Errorf("未识别 AUTH 机制 %s：%#v", mechanism, caps.auth)
		}
	}
	if caps.auth["CRAM-MD5"] {
		t.Error("不应声明未提供的机制")
	}
	empty := parseEHLO([]string{"mx.example.test Hello", "HELP"})
	if empty.startTLS || len(empty.auth) != 0 {
		t.Errorf("无扩展时应为空：%#v", empty)
	}
}

func assertNoSecretsInError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("期望非 nil 错误")
	}
	text := err.Error()
	forbidden := []string{
		testSMTPPassword,
		base64.StdEncoding.EncodeToString([]byte(testSMTPPassword)),
		testSMTPFrom,
		base64.StdEncoding.EncodeToString([]byte(testSMTPFrom)),
		base64.StdEncoding.EncodeToString([]byte("\x00" + testSMTPFrom + "\x00" + testSMTPPassword)),
	}
	for _, secret := range forbidden {
		if strings.Contains(text, secret) {
			t.Fatalf("错误泄露凭据/邮箱 %q：%v", secret, text)
		}
	}
	for _, forbidden := range []string{"\r", "\n", "\x00", "\x07"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("错误包含控制字符 %q：%q", forbidden, text)
		}
	}
}
