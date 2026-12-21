package wasm

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// 仅测试在包内替换 DNS/TLS 根；生产路径不导出也不可配置 InsecureSkipVerify。
var (
	lookupIPAddrFn = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return net.DefaultResolver.LookupIPAddr(ctx, host)
	}
	dialContextFn = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	testRootCAs   *x509.CertPool
)

// 固定、脱敏的 http_fetch 失败分类，只用于审计 detail，不向脚本暴露底层错误或响应原文。
const (
	fetchReasonInvalidRequest   = "invalid_request"
	fetchReasonNotAuthorized    = "not_authorized"
	fetchReasonDNS              = "dns_failed"
	fetchReasonNonPublicIP      = "non_public_ip"
	fetchReasonDial             = "dial_failed"
	fetchReasonTLS              = "tls_failed"
	fetchReasonTimeout          = "timeout"
	fetchReasonResponseTooLarge = "response_too_large"
	fetchReasonFetchFailed      = "fetch_failed"
)

type fetchError struct{ reason string }

func (e *fetchError) Error() string { return "http fetch failed: " + e.reason }

func fetchErr(reason string) error { return &fetchError{reason: reason} }

func fetchFailureReason(err error) string {
	if err == nil {
		return ""
	}
	var fe *fetchError
	if errors.As(err, &fe) && fe.reason != "" {
		return fe.reason
	}
	if isTimeoutError(err) {
		return fetchReasonTimeout
	}
	return fetchReasonFetchFailed
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Response 是写到 Wasm 线性内存的受控响应 JSON 模型。
type Response struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

var blockedPrefixes = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32",
	"64:ff9b::/96", "2002::/16", "2001::/32",
)

func mustPrefixes(raw ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// IsPublicIP 拒绝内网、环回、链路本地、未指定、组播、文档/保留地址及内嵌 IPv4 的映射形式。
func IsPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return addr.IsGlobalUnicast()
}

func hostAllowed(list []string, host string) bool {
	return ContainsHost(list, strings.ToLower(host))
}

// preferIPv4 在所有解析结果均已校验为公网地址后，把 IPv4 排在 IPv6 之前，
// 避免无 IPv6 路由的容器被首条 AAAA 连接等待拖垮；地址顺序变化不绕过任何固定 IP 拨号约束。
func preferIPv4(list []net.IPAddr) []net.IPAddr {
	out := make([]net.IPAddr, 0, len(list))
	for _, entry := range list {
		if entry.IP.To4() != nil {
			out = append(out, entry)
		}
	}
	for _, entry := range list {
		if entry.IP.To4() == nil {
			out = append(out, entry)
		}
	}
	return out
}

func validateDialTarget(host, addr string) (string, error) {
	reqHost, reqPort, err := net.SplitHostPort(addr)
	if err != nil || !strings.EqualFold(reqHost, host) || reqPort != "443" {
		return "", fetchErr(fetchReasonDial)
	}
	return reqPort, nil
}

func dialPinned(ctx context.Context, network, port string, pinned []net.IPAddr) (net.Conn, error) {
	var lastErr error
	for _, ipAddr := range pinned {
		conn, err := dialContextFn(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	if ctx.Err() != nil || isTimeoutError(lastErr) {
		return nil, fetchErr(fetchReasonTimeout)
	}
	return nil, fetchErr(fetchReasonDial)
}

// safeHTTPFetch 在拨号前校验授权主机、HTTPS 与 DNS 解析结果，并直接连接已校验 IP，防 DNS rebinding。
func safeHTTPFetch(ctx context.Context, requestJSON []byte, allowed []string, maxBytes int64) (Response, error) {
	var req struct {
		URL     string            `json:"url"`
		Method  string            `json:"method"`
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
	}
	if err := jsonUnmarshalStrict(requestJSON, &req); err != nil {
		return Response{}, fetchErr(fetchReasonInvalidRequest)
	}
	rawURL := strings.TrimSpace(req.URL)
	if rawURL == "" || strings.ContainsAny(rawURL, "\\\r\n\t ") {
		return Response{}, fetchErr(fetchReasonInvalidRequest)
	}
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Fragment != "" {
		return Response{}, fetchErr(fetchReasonInvalidRequest)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || u.Port() != "" && u.Port() != "443" {
		return Response{}, fetchErr(fetchReasonInvalidRequest)
	}
	if !hostAllowed(allowed, host) {
		return Response{}, fetchErr(fetchReasonNotAuthorized)
	}
	if _, ok := normalizeCapabilityHost(host); !ok {
		return Response{}, fetchErr(fetchReasonNotAuthorized)
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodPost {
		return Response{}, fetchErr(fetchReasonInvalidRequest)
	}
	if len(req.Body) > 1<<20 || len(req.Headers) > 32 {
		return Response{}, fetchErr(fetchReasonInvalidRequest)
	}
	fetchCtx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()
	ips, err := lookupIPAddrFn(fetchCtx, host)
	if err != nil {
		if isTimeoutError(err) || errors.Is(fetchCtx.Err(), context.DeadlineExceeded) {
			return Response{}, fetchErr(fetchReasonTimeout)
		}
		return Response{}, fetchErr(fetchReasonDNS)
	}
	if len(ips) == 0 {
		return Response{}, fetchErr(fetchReasonDNS)
	}
	// 任一解析结果落入非公网段即整体拒绝，防止轮询到内网或混合应答绕过。
	pinned := make([]net.IPAddr, 0, len(ips))
	for _, entry := range ips {
		if !IsPublicIP(entry.IP) {
			return Response{}, fetchErr(fetchReasonNonPublicIP)
		}
		pinned = append(pinned, entry)
	}
	pinned = preferIPv4(pinned)
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			reqPort, targetErr := validateDialTarget(host, addr)
			if targetErr != nil {
				return nil, targetErr
			}
			return dialPinned(dialCtx, network, reqPort, pinned)
		},
		DialTLSContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			reqPort, targetErr := validateDialTarget(host, addr)
			if targetErr != nil {
				return nil, targetErr
			}
			raw, dialErr := dialPinned(dialCtx, network, reqPort, pinned)
			if dialErr != nil {
				return nil, dialErr
			}
			tlsConn := tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: testRootCAs})
			handshakeCtx, cancel := context.WithTimeout(dialCtx, FetchTimeout)
			defer cancel()
			if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
				_ = raw.Close()
				if isTimeoutError(err) || errors.Is(handshakeCtx.Err(), context.DeadlineExceeded) {
					return nil, fetchErr(fetchReasonTimeout)
				}
				return nil, fetchErr(fetchReasonTLS)
			}
			return tlsConn, nil
		},
		ResponseHeaderTimeout: FetchTimeout,
		ExpectContinueTimeout: time.Second,
		MaxIdleConns:          0,
		DisableKeepAlives:     true,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: testRootCAs},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   FetchTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// 重定向可能指向未授权/内网主机，宿主一律不跟随。
			return http.ErrUseLastResponse
		},
	}
	httpReq, err := http.NewRequestWithContext(fetchCtx, method, rawURL, strings.NewReader(req.Body))
	if err != nil {
		return Response{}, fetchErr(fetchReasonInvalidRequest)
	}
	httpReq.Host = u.Host
	httpReq.Header.Set("User-Agent", "myblog-wasm-fetch/1.0")
	for k, v := range req.Headers {
		lower := strings.ToLower(strings.TrimSpace(k))
		if lower == "" || lower == "host" || lower == "cookie" || lower == "authorization" || strings.ContainsAny(k+v, "\r\n\x00") {
			continue
		}
		httpReq.Header.Set(k, v)
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		var fe *fetchError
		if errors.As(err, &fe) {
			return Response{}, fe
		}
		if isTimeoutError(err) || errors.Is(fetchCtx.Err(), context.DeadlineExceeded) {
			return Response{}, fetchErr(fetchReasonTimeout)
		}
		return Response{}, fetchErr(fetchReasonFetchFailed)
	}
	defer resp.Body.Close()
	limit := maxBytes
	if limit <= 0 {
		limit = 256 << 10
	}
	if resp.ContentLength > limit {
		return Response{}, fetchErr(fetchReasonResponseTooLarge)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		if isTimeoutError(err) || errors.Is(fetchCtx.Err(), context.DeadlineExceeded) {
			return Response{}, fetchErr(fetchReasonTimeout)
		}
		return Response{}, fetchErr(fetchReasonFetchFailed)
	}
	if int64(len(body)) > limit {
		return Response{}, fetchErr(fetchReasonResponseTooLarge)
	}
	out := Response{Status: resp.StatusCode, Headers: map[string]string{}, Body: strings.ToValidUTF8(string(body), "\uFFFD")}
	for k, vals := range resp.Header {
		if len(vals) > 0 {
			out.Headers[k] = strings.Join(vals, ", ")
		}
	}
	return out, nil
}

func jsonUnmarshalStrict(data []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing JSON")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
