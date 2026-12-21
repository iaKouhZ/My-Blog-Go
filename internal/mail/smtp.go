// Package mail 提供仅依赖标准库的 SMTP 发信客户端。
//
// 每次 Send 都新建连接，Client 可被多个 goroutine 并发使用。授权码与用户名只用于
// 协议交互，不会进入日志或错误文本；服务器返回的文本在写入错误前会做脱敏和截断。
package mail

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// EncryptionNone 为明文 SMTP（仅建议用于可信内网或本机中继）。
	EncryptionNone = "none"
	// EncryptionSSL 为隐式 TLS（SMTPS，常见端口 465）。
	EncryptionSSL = "ssl"
	// EncryptionTLS 为明文建连后通过 STARTTLS 升级（常见端口 587）。
	EncryptionTLS = "tls"

	defaultTimeout       = 15 * time.Second
	maxResponseLineBytes = 4096
	maxResponseLines     = 64
	maxResponseBytes     = 64 * 1024
	maxResponseTextRunes = 160
	mimeBase64LineBytes  = 76
	redactedMarker       = "[已隐藏]"
)

var errLineTooLong = errors.New("响应行过长")

// Config 是 SMTP 客户端配置。Timeout 为零时使用 15 秒；TLSConfig 为零时使用系统根证书。
type Config struct {
	Host        string
	Port        int
	Encryption  string // none / ssl / tls
	Username    string
	Password    string
	FromName    string
	FromAddress string        // 可选；为空时沿用 PHP 行为，使用 Username 作为信封发件人
	Timeout     time.Duration // 每次网络读写的最长等待时间；零值表示 15 秒
	TLSConfig   *tls.Config   // 可选，用于测试注入 RootCAs；禁止 InsecureSkipVerify
}

// Client 是并发安全的 SMTP 客户端，不保存连接状态。
type Client struct {
	cfg        Config
	tlsConfig  *tls.Config
	clientName string
	secrets    []string
	now        func() time.Time
}

// String 返回脱敏摘要，避免调用方误用 fmt 打印客户端时泄露授权码。
func (c *Client) String() string {
	if c == nil {
		return "mail.Client(nil)"
	}
	return fmt.Sprintf("mail.Client{host=%q port=%d encryption=%q timeout=%s}", c.cfg.Host, c.cfg.Port, c.cfg.Encryption, c.cfg.Timeout)
}

// GoString 覆盖 %#v 格式化，返回与 String 相同的脱敏摘要。
func (c *Client) GoString() string {
	return c.String()
}

// New 校验配置并构造客户端。它不会发起网络连接。
func New(cfg Config) (*Client, error) {
	host, err := normalizeHost(cfg.Host)
	if err != nil {
		return nil, err
	}
	encryption := strings.ToLower(strings.TrimSpace(cfg.Encryption))
	switch encryption {
	case EncryptionNone, EncryptionSSL, EncryptionTLS:
	default:
		return nil, errors.New("SMTP 加密方式只能为 none、ssl 或 tls")
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, errors.New("SMTP 端口必须在 1-65535 之间")
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	} else if timeout < 0 {
		return nil, errors.New("SMTP 超时时间不能为负数")
	}
	username := cfg.Username
	if username != "" {
		if err := validateAddress(username); err != nil {
			return nil, errors.New("SMTP 用户名必须是有效的邮箱地址")
		}
	}
	if cfg.Password != "" && username == "" {
		return nil, errors.New("SMTP 密码非空时必须配置用户名")
	}
	fromAddress := cfg.FromAddress
	if fromAddress == "" {
		fromAddress = username
	}
	if fromAddress == "" {
		return nil, errors.New("SMTP 发件地址未配置")
	}
	if err := validateAddress(fromAddress); err != nil {
		return nil, errors.New("SMTP 发件地址无效")
	}
	if err := validateHeaderText(cfg.FromName); err != nil {
		return nil, errors.New("SMTP 发件人名称无效：包含控制字符或不是有效 UTF-8")
	}
	tlsConfig, err := buildTLSConfig(host, cfg.TLSConfig)
	if err != nil {
		return nil, err
	}

	cfg.Host = host
	cfg.Encryption = encryption
	cfg.Timeout = timeout
	cfg.FromAddress = fromAddress
	cfg.TLSConfig = nil // 不持有调用方可变指针，连接时再克隆内部模板
	client := &Client{
		cfg:        cfg,
		tlsConfig:  tlsConfig,
		clientName: defaultClientName(),
		secrets:    collectSecrets(username, cfg.Password, fromAddress),
	}
	return client, nil
}

// Send 发送纯文本邮件。to 为单个收件人，subject 与 body 按 UTF-8 编码；
// 正文与 PHP 实现一致使用 text/plain + base64。ctx 取消或超时会中断网络读写。
func (c *Client) Send(ctx context.Context, to, subject, body string) error {
	if c == nil {
		return errors.New("SMTP 客户端未初始化")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateAddress(to); err != nil {
		return fmt.Errorf("收件人地址无效：%w", err)
	}
	if err := validateHeaderText(subject); err != nil {
		return fmt.Errorf("邮件主题无效：%w", err)
	}
	if err := validateHeaderText(c.cfg.FromName); err != nil {
		return fmt.Errorf("发件人名称无效：%w", err)
	}
	if !utf8.ValidString(body) {
		return errors.New("邮件正文不是有效的 UTF-8")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("SMTP 发送已取消：%w", err)
	}

	dialer := net.Dialer{Timeout: c.cfg.Timeout}
	address := net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("SMTP 连接失败：%w", ctxErr)
		}
		return fmt.Errorf("SMTP 连接失败：%w", err)
	}

	session := &smtpSession{
		ctx:        ctx,
		raw:        raw,
		conn:       raw,
		reader:     bufio.NewReader(raw),
		timeout:    c.cfg.Timeout,
		secrets:    c.secrets,
		clientName: c.clientName,
		now:        c.now,
	}
	// 取消时把底层连接 deadline 拨到过去，以打断阻塞中的握手或读写。
	stopWatch := context.AfterFunc(ctx, func() {
		_ = raw.SetDeadline(time.Now())
	})
	defer raw.Close()
	defer stopWatch()

	if err := session.handshake(c.cfg, c.tlsConfig.Clone()); err != nil {
		return err
	}
	sendErr := session.transmit(c.cfg, to, subject, body)
	session.quit()
	return sendErr
}

func normalizeHost(raw string) (string, error) {
	host := strings.TrimSpace(raw)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if host == "" {
		return "", errors.New("SMTP 主机不能为空")
	}
	for i := 0; i < len(host); i++ {
		if host[i] <= 0x20 || host[i] >= 0x7f {
			return "", errors.New("SMTP 主机包含非法字符")
		}
	}
	if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return "", errors.New("SMTP 主机格式无效")
	}
	if strings.ContainsAny(host, "/\\@?#") {
		return "", errors.New("SMTP 主机格式无效")
	}
	return host, nil
}

func buildTLSConfig(host string, provided *tls.Config) (*tls.Config, error) {
	if provided != nil && provided.InsecureSkipVerify {
		return nil, errors.New("SMTP TLS 配置禁止跳过证书校验")
	}
	var cfg *tls.Config
	if provided != nil {
		cfg = provided.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if cfg.InsecureSkipVerify {
		return nil, errors.New("SMTP TLS 配置禁止跳过证书校验")
	}
	return cfg, nil
}

func validateAddress(addr string) error {
	if addr == "" {
		return errors.New("邮箱地址为空")
	}
	for i := 0; i < len(addr); i++ {
		if addr[i] <= 0x20 || addr[i] >= 0x7f {
			return errors.New("邮箱地址包含非法字符")
		}
	}
	parsed, err := mail.ParseAddress(addr)
	if err != nil || parsed.Name != "" || parsed.Address != addr {
		return errors.New("邮箱地址格式无效")
	}
	return nil
}

func validateHeaderText(value string) error {
	if !utf8.ValidString(value) {
		return errors.New("不是有效的 UTF-8")
	}
	for _, r := range value {
		// CR/LF 会造成邮件头注入；其余控制字符与 Unicode 行分隔符也不允许进入头部。
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return errors.New("包含非法控制字符")
		}
	}
	return nil
}

func defaultClientName() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		return "localhost"
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		allowed := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_'
		if !allowed {
			return "localhost"
		}
	}
	return host
}

func collectSecrets(values ...string) []string {
	return mergeSecrets(nil, values...)
}

func mergeSecrets(existing []string, values ...string) []string {
	seen := make(map[string]struct{})
	secrets := make([]string, 0, len(existing)+len(values)*2)
	for _, value := range existing {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		secrets = append(secrets, value)
	}
	for _, value := range values {
		for _, candidate := range []string{value, base64.StdEncoding.EncodeToString([]byte(value))} {
			if candidate == "" {
				continue
			}
			if _, ok := seen[candidate]; ok {
				continue
			}
			seen[candidate] = struct{}{}
			secrets = append(secrets, candidate)
		}
	}
	sort.Slice(secrets, func(i, j int) bool {
		if len(secrets[i]) != len(secrets[j]) {
			return len(secrets[i]) > len(secrets[j])
		}
		return secrets[i] < secrets[j]
	})
	return secrets
}

func redactSecrets(text string, secrets []string) string {
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		text = strings.ReplaceAll(text, secret, redactedMarker)
	}
	return text
}

func sanitizeResponseText(text string, maxRunes int) string {
	text = strings.Map(func(r rune) rune {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			return ' '
		case unicode.IsControl(r) || r == '\u2028' || r == '\u2029':
			return -1
		default:
			return r
		}
	}, text)
	text = strings.TrimSpace(text)
	runes := []rune(text)
	if len(runes) > maxRunes {
		text = string(runes[:maxRunes]) + "…"
	}
	return text
}

type smtpResponse struct {
	code  int
	lines []string
}

type ehloCapabilities struct {
	startTLS bool
	auth     map[string]bool
}

type smtpSession struct {
	ctx        context.Context
	raw        net.Conn
	conn       net.Conn
	reader     *bufio.Reader
	timeout    time.Duration
	secrets    []string
	clientName string
	now        func() time.Time
}

func (s *smtpSession) handshake(cfg Config, tlsConfig *tls.Config) error {
	if cfg.Encryption == EncryptionSSL {
		if err := s.startTLS(tlsConfig); err != nil {
			return err
		}
	}
	greeting, err := s.readResponse("连接问候")
	if err != nil {
		return err
	}
	if greeting.code != 220 {
		return s.responseError("连接问候", 220, greeting)
	}
	// STARTTLS 前只有 EHLO 能声明能力，因此该阶段不允许回退 HELO。
	caps, err := s.hello(cfg.Encryption == EncryptionTLS)
	if err != nil {
		return err
	}
	if cfg.Encryption == EncryptionTLS {
		if !caps.startTLS {
			return errors.New("SMTP STARTTLS 失败：服务器未声明支持 STARTTLS")
		}
		if _, err := s.expect("STARTTLS", "STARTTLS", 220); err != nil {
			return err
		}
		// 升级前若缓冲区已有明文数据，可能存在响应注入，必须拒绝继续。
		if buffered := s.reader.Buffered(); buffered > 0 {
			return fmt.Errorf("SMTP STARTTLS 失败：升级前存在 %d 字节多余响应数据", buffered)
		}
		if err := s.startTLS(tlsConfig); err != nil {
			return err
		}
		caps, err = s.hello(false)
		if err != nil {
			return err
		}
	}
	if cfg.Username != "" {
		return s.authenticate(cfg.Username, cfg.Password, caps)
	}
	return nil
}

func (s *smtpSession) hello(requireEHLO bool) (ehloCapabilities, error) {
	var caps ehloCapabilities
	resp, err := s.command("EHLO", "EHLO "+s.clientName)
	if err != nil {
		return caps, err
	}
	if resp.code == 250 {
		return parseEHLO(resp.lines), nil
	}
	ehloErr := s.responseError("EHLO", 250, resp)
	if requireEHLO {
		return caps, ehloErr
	}
	// 与 PHP 客户端一致：服务器拒绝 EHLO 时回退 HELO；此时没有任何扩展能力。
	resp, err = s.command("HELO", "HELO "+s.clientName)
	if err != nil {
		return caps, err
	}
	if resp.code != 250 {
		return caps, s.responseError("HELO", 250, resp)
	}
	return caps, nil
}

func parseEHLO(lines []string) ehloCapabilities {
	caps := ehloCapabilities{auth: make(map[string]bool)}
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		keyword := strings.ToUpper(fields[0])
		switch {
		case keyword == "STARTTLS":
			caps.startTLS = true
		case keyword == "AUTH":
			for _, mechanism := range fields[1:] {
				caps.auth[strings.ToUpper(mechanism)] = true
			}
		case strings.HasPrefix(keyword, "AUTH="):
			// 兼容旧式 "AUTH=LOGIN PLAIN" 声明。
			if first := strings.TrimPrefix(keyword, "AUTH="); first != "" {
				caps.auth[first] = true
			}
			for _, mechanism := range fields[1:] {
				caps.auth[strings.ToUpper(mechanism)] = true
			}
		}
	}
	return caps
}

func (s *smtpSession) authenticate(username, password string, caps ehloCapabilities) error {
	// PHP 源实现固定使用 AUTH LOGIN；服务器只声明 PLAIN 时作为兼容回退。
	if caps.auth["LOGIN"] {
		if _, err := s.expect("AUTH LOGIN", "AUTH LOGIN", 334); err != nil {
			return err
		}
		userToken := base64.StdEncoding.EncodeToString([]byte(username))
		if _, err := s.expect("AUTH LOGIN 用户名", userToken, 334); err != nil {
			return err
		}
		passToken := base64.StdEncoding.EncodeToString([]byte(password))
		s.addSecrets(passToken)
		if _, err := s.expect("AUTH LOGIN 凭据", passToken, 235); err != nil {
			return err
		}
		return nil
	}
	if caps.auth["PLAIN"] {
		token := base64.StdEncoding.EncodeToString([]byte("\x00" + username + "\x00" + password))
		s.addSecrets(token)
		if _, err := s.expect("AUTH PLAIN", "AUTH PLAIN "+token, 235); err != nil {
			return err
		}
		return nil
	}
	return errors.New("SMTP 认证失败：服务器未声明 AUTH LOGIN 或 AUTH PLAIN")
}

func (s *smtpSession) addSecrets(extra ...string) {
	s.secrets = mergeSecrets(s.secrets, extra...)
}

func (s *smtpSession) transmit(cfg Config, to, subject, body string) error {
	if _, err := s.expect("MAIL FROM", "MAIL FROM:<"+cfg.FromAddress+">", 250); err != nil {
		return err
	}
	if _, err := s.expect("RCPT TO", "RCPT TO:<"+to+">", 250); err != nil {
		return err
	}
	if _, err := s.expect("DATA", "DATA", 354); err != nil {
		return err
	}
	timestamp := time.Now()
	if s.now != nil {
		timestamp = s.now()
	}
	payload := buildMessage(cfg.FromName, cfg.FromAddress, to, subject, body, timestamp)
	if _, err := s.expect("DATA 正文", dotStuff(payload)+"\r\n.", 250); err != nil {
		return err
	}
	return nil
}

func (s *smtpSession) startTLS(tlsConfig *tls.Config) error {
	if err := s.resetDeadline(); err != nil {
		return s.ioError("TLS 握手", err)
	}
	tlsConn := tls.Client(s.raw, tlsConfig)
	if err := tlsConn.HandshakeContext(s.ctx); err != nil {
		return s.ioError("TLS 握手", err)
	}
	if err := s.ctx.Err(); err != nil {
		return s.ioError("TLS 握手", err)
	}
	s.conn = tlsConn
	s.reader = bufio.NewReader(tlsConn)
	return nil
}

func (s *smtpSession) expect(label, command string, expected int) (smtpResponse, error) {
	resp, err := s.command(label, command)
	if err != nil {
		return resp, err
	}
	if resp.code != expected {
		return resp, s.responseError(label, expected, resp)
	}
	return resp, nil
}

func (s *smtpSession) command(label, command string) (smtpResponse, error) {
	if err := s.resetDeadline(); err != nil {
		return smtpResponse{}, s.ioError(label, err)
	}
	if err := writeAll(s.conn, []byte(command+"\r\n")); err != nil {
		return smtpResponse{}, s.ioError(label, err)
	}
	return s.readResponse(label)
}

func (s *smtpSession) readResponse(label string) (smtpResponse, error) {
	if err := s.resetDeadline(); err != nil {
		return smtpResponse{}, s.ioError(label, err)
	}
	var resp smtpResponse
	total := 0
	for i := 0; i < maxResponseLines; i++ {
		line, err := readLine(s.reader, maxResponseLineBytes)
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				return smtpResponse{}, fmt.Errorf("SMTP %s：响应行过长", label)
			}
			return smtpResponse{}, s.ioError(label, err)
		}
		total += len(line) + 2
		if total > maxResponseBytes {
			return smtpResponse{}, fmt.Errorf("SMTP %s：响应超过大小上限", label)
		}
		if len(line) < 3 || !isThreeDigits(line[:3]) {
			return smtpResponse{}, fmt.Errorf("SMTP %s：响应格式无效", label)
		}
		code, err := strconv.Atoi(line[:3])
		if err != nil {
			return smtpResponse{}, fmt.Errorf("SMTP %s：响应格式无效", label)
		}
		if resp.code == 0 {
			resp.code = code
		} else if resp.code != code {
			return smtpResponse{}, fmt.Errorf("SMTP %s：多行响应状态码不一致", label)
		}
		text := ""
		final := false
		if len(line) == 3 {
			final = true
		} else {
			switch line[3] {
			case '-':
				text = line[4:]
			case ' ':
				text = line[4:]
				final = true
			default:
				return smtpResponse{}, fmt.Errorf("SMTP %s：响应格式无效", label)
			}
		}
		resp.lines = append(resp.lines, text)
		if final {
			return resp, nil
		}
	}
	return smtpResponse{}, fmt.Errorf("SMTP %s：响应行数超过上限", label)
}

func (s *smtpSession) responseError(label string, expected int, resp smtpResponse) error {
	parts := make([]string, 0, len(resp.lines))
	for _, line := range resp.lines {
		if len(parts) >= 3 {
			break
		}
		cleaned := sanitizeResponseText(redactSecrets(line, s.secrets), maxResponseTextRunes)
		if cleaned != "" {
			parts = append(parts, cleaned)
		}
	}
	message := sanitizeResponseText(redactSecrets(strings.Join(parts, " / "), s.secrets), maxResponseTextRunes)
	if message == "" {
		return fmt.Errorf("SMTP %s 失败：期望 %d，收到 %d", label, expected, resp.code)
	}
	return fmt.Errorf("SMTP %s 失败：期望 %d，收到 %d（%s）", label, expected, resp.code, message)
}

func (s *smtpSession) resetDeadline() error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(s.timeout)
	if ctxDeadline, ok := s.ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := s.conn.SetDeadline(deadline); err != nil {
		return err
	}
	// 注册的 AfterFunc 是异步的；这里再次检查，避免取消后又被设置成未来 deadline。
	if err := s.ctx.Err(); err != nil {
		_ = s.conn.SetDeadline(time.Now())
		return err
	}
	return nil
}

func (s *smtpSession) ioError(label string, err error) error {
	if ctxErr := s.ctx.Err(); ctxErr != nil {
		return fmt.Errorf("SMTP %s：%w", label, ctxErr)
	}
	// 连接 deadline 与 context deadline 可能同时触发：即使 context 定时器尚未
	// 写入 Err，只要已越过 context 截止时间，也按 context 超时归类，避免误判为普通读写超时。
	if errors.Is(err, os.ErrDeadlineExceeded) {
		if deadline, ok := s.ctx.Deadline(); ok && !time.Now().Before(deadline) {
			return fmt.Errorf("SMTP %s：%w", label, context.DeadlineExceeded)
		}
	}
	return fmt.Errorf("SMTP %s：%w", label, err)
}

func (s *smtpSession) quit() {
	if s.ctx.Err() != nil {
		return
	}
	// DATA 结果已经确定，QUIT 只是礼貌关闭；失败不覆盖发送结果，避免调用方误判后重复投递。
	if err := s.conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return
	}
	_, _ = io.WriteString(s.conn, "QUIT\r\n")
}

func readLine(reader *bufio.Reader, limit int) (string, error) {
	buf := make([]byte, 0, 128)
	for {
		fragment, err := reader.ReadSlice('\n')
		if len(buf)+len(fragment) > limit {
			return "", errLineTooLong
		}
		buf = append(buf, fragment...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return "", err
		}
		break
	}
	if n := len(buf); n > 0 && buf[n-1] == '\n' {
		buf = buf[:n-1]
	}
	if n := len(buf); n > 0 && buf[n-1] == '\r' {
		buf = buf[:n-1]
	}
	return string(buf), nil
}

func isThreeDigits(data string) bool {
	if len(data) != 3 {
		return false
	}
	for _, c := range data {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func writeAll(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func buildMessage(fromName, from, to, subject, body string, date time.Time) string {
	var b strings.Builder
	b.WriteString("Date: ")
	b.WriteString(date.Format(time.RFC1123Z))
	b.WriteString("\r\n")
	b.WriteString("From: =?UTF-8?B?")
	b.WriteString(base64.StdEncoding.EncodeToString([]byte(fromName)))
	b.WriteString("?= <")
	b.WriteString(from)
	b.WriteString(">\r\n")
	b.WriteString("To: <")
	b.WriteString(to)
	b.WriteString(">\r\n")
	b.WriteString("Subject: =?UTF-8?B?")
	b.WriteString(base64.StdEncoding.EncodeToString([]byte(subject)))
	b.WriteString("?=\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: base64\r\n")
	b.WriteString("\r\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(body))
	for start := 0; start < len(encoded); start += mimeBase64LineBytes {
		end := start + mimeBase64LineBytes
		if end > len(encoded) {
			end = len(encoded)
		}
		b.WriteString(encoded[start:end])
		b.WriteString("\r\n")
	}
	return b.String()
}

// dotStuff 在每行行首为 '.' 时补一个点，防止正文提前终止 DATA；与 PHP 的 /^\./m 等价。
func dotStuff(payload string) string {
	var b strings.Builder
	b.Grow(len(payload) + 8)
	atLineStart := true
	for i := 0; i < len(payload); i++ {
		c := payload[i]
		if atLineStart && c == '.' {
			b.WriteByte('.')
		}
		b.WriteByte(c)
		atLineStart = c == '\n'
	}
	return b.String()
}
