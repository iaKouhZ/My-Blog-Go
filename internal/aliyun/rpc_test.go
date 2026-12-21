package aliyun

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 以下均为明显仅用于单元测试的伪造值，不是任何真实阿里云凭据。
const (
	testDummyAccessKeyID     = "test-only-dummy-access-key-id"
	testDummyAccessKeySecret = "test-only-DUMMY-secret-DO-NOT-USE-7f3a9c"
	testDummyFixedNonce      = "test-only-fixed-nonce-0001"
	testDummyTimestamp       = "2026-01-02T03:04:05Z"
	testDummyExpectedSig     = "1WG6Iz88d0z7Twe/IBhfVcbzOPE="
	testDummyExpectedSigGet  = "KGqoA9DyBsOjKPFpcwbn24s7YQI="
)

func TestDefaultEndpoint(t *testing.T) {
	if DefaultEndpoint != "https://dysmsapi.aliyuncs.com/" {
		t.Fatalf("DefaultEndpoint = %q", DefaultEndpoint)
	}
	if APIVersion != "2017-05-25" {
		t.Fatalf("APIVersion = %q", APIVersion)
	}
}

func TestClientFormattingRedactsSecret(t *testing.T) {
	client := &Client{AccessKeyID: testDummyAccessKeyID, AccessKeySecret: testDummyAccessKeySecret}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		out := fmt.Sprintf(format, client)
		for _, forbidden := range []string{testDummyAccessKeySecret, testDummyAccessKeyID} {
			if strings.Contains(out, forbidden) {
				t.Fatalf("格式化 %s 泄露 AccessKey 信息 %q：%s", format, forbidden, out)
			}
		}
		if !strings.Contains(out, DefaultEndpoint) {
			t.Errorf("格式化 %s 缺少默认端点摘要：%s", format, out)
		}
	}
	var nilClient *Client
	if out := fmt.Sprintf("%v", nilClient); !strings.Contains(out, "nil") {
		t.Errorf("nil 客户端摘要异常：%s", out)
	}
}

func TestPercentEncode(t *testing.T) {
	cases := map[string]string{
		"":                               "",
		"AZaz09-_.~":                     "AZaz09-_.~",
		"a b":                            "a%20b",
		"~":                              "~",
		"*":                              "%2A",
		"+":                              "%2B",
		"/":                              "%2F",
		":":                              "%3A",
		"%":                              "%25",
		"!*'()":                          "%21%2A%27%28%29",
		"测试":                             "%E6%B5%8B%E8%AF%95",
		`{"code":"123456","min":"10"}`:   "%7B%22code%22%3A%22123456%22%2C%22min%22%3A%2210%22%7D",
		"a b~*+/%:@中":                    "a%20b~%2A%2B%2F%25%3A%40%E4%B8%AD",
		"plus+and space and equals=and&": "plus%2Band%20space%20and%20equals%3Dand%26",
	}
	for input, want := range cases {
		if got := percentEncode(input); got != want {
			t.Errorf("percentEncode(%q) = %q, want %q", input, got, want)
		}
	}
}

// 测试向量由独立的 Python 标准库实现（urllib.parse.quote(safe="-_.~") + hmac）生成，
// 期望值硬编码于此，不调用生产路径的签名/编码函数。
func TestStandardSignatureVector(t *testing.T) {
	params := map[string]string{
		"Action":           "SendSmsVerifyCode",
		"AccessKeyId":      testDummyAccessKeyID,
		"Format":           "JSON",
		"RegionId":         "cn-hangzhou",
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureNonce":   testDummyFixedNonce,
		"SignatureVersion": "1.0",
		"Timestamp":        testDummyTimestamp,
		"Version":          "2017-05-25",
		"PhoneNumber":      "13800000000",
		"TemplateParam":    `{"code":"123456","min":"10"}`,
		"SignName":         "测试签名 ~*+",
		"OutId":            "register/测试",
	}
	wantCanonical := "AccessKeyId=test-only-dummy-access-key-id&Action=SendSmsVerifyCode&Format=JSON&OutId=register%2F%E6%B5%8B%E8%AF%95&PhoneNumber=13800000000&RegionId=cn-hangzhou&SignName=%E6%B5%8B%E8%AF%95%E7%AD%BE%E5%90%8D%20~%2A%2B&SignatureMethod=HMAC-SHA1&SignatureNonce=test-only-fixed-nonce-0001&SignatureVersion=1.0&TemplateParam=%7B%22code%22%3A%22123456%22%2C%22min%22%3A%2210%22%7D&Timestamp=2026-01-02T03%3A04%3A05Z&Version=2017-05-25"
	if got := canonicalQuery(params); got != wantCanonical {
		t.Fatalf("canonicalQuery mismatch\n got: %s\nwant: %s", got, wantCanonical)
	}
	wantStringToSign := "POST&%2F&AccessKeyId%3Dtest-only-dummy-access-key-id%26Action%3DSendSmsVerifyCode%26Format%3DJSON%26OutId%3Dregister%252F%25E6%25B5%258B%25E8%25AF%2595%26PhoneNumber%3D13800000000%26RegionId%3Dcn-hangzhou%26SignName%3D%25E6%25B5%258B%25E8%25AF%2595%25E7%25AD%25BE%25E5%2590%258D%2520~%252A%252B%26SignatureMethod%3DHMAC-SHA1%26SignatureNonce%3Dtest-only-fixed-nonce-0001%26SignatureVersion%3D1.0%26TemplateParam%3D%257B%2522code%2522%253A%2522123456%2522%252C%2522min%2522%253A%252210%2522%257D%26Timestamp%3D2026-01-02T03%253A04%253A05Z%26Version%3D2017-05-25"
	if got := stringToSign("POST", params); got != wantStringToSign {
		t.Fatalf("stringToSign mismatch\n got: %s\nwant: %s", got, wantStringToSign)
	}
	if got := signRPC("POST", params, testDummyAccessKeySecret); got != testDummyExpectedSig {
		t.Fatalf("signRPC POST = %q, want %q", got, testDummyExpectedSig)
	}

	// 排序验证：ASCII 大写在前、小写在后、中文最后；空格 %20、~ 不转义、* %2A、+ %2B。
	sortParams := map[string]string{"Zed": "last", "alpha": "lower", "Beta": "a b", "tilde": "~*+", "中": "值"}
	wantSortCanonical := "Beta=a%20b&Zed=last&alpha=lower&tilde=~%2A%2B&%E4%B8%AD=%E5%80%BC"
	if got := canonicalQuery(sortParams); got != wantSortCanonical {
		t.Fatalf("sorted canonicalQuery = %q, want %q", got, wantSortCanonical)
	}
	if got := signRPC("GET", sortParams, testDummyAccessKeySecret); got != testDummyExpectedSigGet {
		t.Fatalf("signRPC GET = %q, want %q", got, testDummyExpectedSigGet)
	}
	// 请求方法必须大写参与 StringToSign；小写入参得到同一结果。
	if got := signRPC("post", params, testDummyAccessKeySecret); got != testDummyExpectedSig {
		t.Fatalf("signRPC lowercase post = %q, want %q", got, testDummyExpectedSig)
	}
}

func TestCallSuccessAgainstTLSServer(t *testing.T) {
	params := map[string]string{
		"PhoneNumber":   "13800000000",
		"SignName":      "测试签名 ~*+",
		"TemplateParam": `{"code":"123456","min":"10"}`,
		"OutId":         "register/测试",
		"SchemeName":    "", // 空业务参数应被剔除且不参与签名
	}
	var (
		mu      sync.Mutex
		gotForm url.Values
	)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
			t.Errorf("Content-Type = %q", ct)
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		captured := make(url.Values, len(r.PostForm))
		for key, values := range r.PostForm {
			if len(values) != 1 {
				t.Errorf("参数 %q 出现 %d 次", key, len(values))
			}
			captured.Set(key, values[0])
		}
		mu.Lock()
		gotForm = captured
		mu.Unlock()
		received := make(map[string]string, len(captured))
		for key := range captured {
			if key != "Signature" {
				received[key] = captured.Get(key)
			}
		}
		if want := testReferenceSignature("POST", received, testDummyAccessKeySecret); captured.Get("Signature") != want {
			t.Errorf("服务器独立计算的签名不一致：got %q want %q", captured.Get("Signature"), want)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"Code":"OK","Message":"OK","RequestId":"req-test-001","BizId":"biz-001","Data":{"nested":true}}`)
	}))
	defer server.Close()

	client := &Client{
		AccessKeyID:     testDummyAccessKeyID,
		AccessKeySecret: testDummyAccessKeySecret,
		Endpoint:        server.URL + "/",
		HTTPClient:      server.Client(),
		now:             func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 999, time.UTC) },
		nonce:           func() (string, error) { return testDummyFixedNonce, nil },
	}
	resp, err := client.Call(context.Background(), "SendSmsVerifyCode", params)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if resp["Code"] != "OK" || resp["RequestId"] != "req-test-001" || resp["BizId"] != "biz-001" {
		t.Fatalf("unexpected response: %#v", resp)
	}
	data, ok := resp["Data"].(map[string]any)
	if !ok || data["nested"] != true {
		t.Fatalf("nested Data = %#v", resp["Data"])
	}
	mu.Lock()
	form := gotForm
	mu.Unlock()

	wantCommon := map[string]string{
		"Action":           "SendSmsVerifyCode",
		"Format":           "JSON",
		"Version":          "2017-05-25",
		"AccessKeyId":      testDummyAccessKeyID,
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureNonce":   testDummyFixedNonce,
		"SignatureVersion": "1.0",
		"Timestamp":        testDummyTimestamp,
		"RegionId":         "cn-hangzhou",
	}
	for key, want := range wantCommon {
		if got := form.Get(key); got != want {
			t.Errorf("公共参数 %s = %q, want %q", key, got, want)
		}
	}
	for key, value := range params {
		if value == "" {
			if form.Has(key) {
				t.Errorf("空业务参数 %s 不应发送", key)
			}
			continue
		}
		if got := form.Get(key); got != value {
			t.Errorf("业务参数 %s = %q, want %q", key, got, value)
		}
	}
	if form.Has("SchemeName") {
		t.Error("SchemeName 为空时不应出现在表单中")
	}
	if got := form.Get("Signature"); got != testDummyExpectedSig {
		t.Fatalf("端到端签名 = %q, want %q", got, testDummyExpectedSig)
	}
}

func TestCallRegionOverrideIsSigned(t *testing.T) {
	var (
		mu       sync.Mutex
		received map[string]string
	)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
			return
		}
		captured := make(map[string]string, len(r.PostForm))
		for key, values := range r.PostForm {
			captured[key] = values[0]
		}
		mu.Lock()
		received = captured
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"Code":"OK"}`)
	}))
	defer server.Close()
	client := &Client{
		AccessKeyID:     testDummyAccessKeyID,
		AccessKeySecret: testDummyAccessKeySecret,
		Endpoint:        server.URL,
		HTTPClient:      server.Client(),
		now:             func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
		nonce:           func() (string, error) { return testDummyFixedNonce, nil },
	}
	if _, err := client.Call(context.Background(), "SendSms", map[string]string{"RegionId": "cn-shanghai"}); err != nil {
		t.Fatalf("Call: %v", err)
	}
	mu.Lock()
	got := make(map[string]string, len(received))
	for key, value := range received {
		got[key] = value
	}
	mu.Unlock()
	if got["RegionId"] != "cn-shanghai" {
		t.Fatalf("RegionId = %q, want cn-shanghai", got["RegionId"])
	}
	sig := got["Signature"]
	delete(got, "Signature")
	if want := testReferenceSignature("POST", got, testDummyAccessKeySecret); sig != want {
		t.Fatalf("覆盖 RegionId 后签名 = %q, want %q", sig, want)
	}
}

func TestCallGeneratesFreshNonceAndTimestamp(t *testing.T) {
	var (
		mu         sync.Mutex
		nonces     []string
		timestamps []string
		hits       atomic.Int32
	)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
			return
		}
		received := make(map[string]string)
		for key, values := range r.PostForm {
			received[key] = values[0]
		}
		sig := received["Signature"]
		delete(received, "Signature")
		if want := testReferenceSignature("POST", received, testDummyAccessKeySecret); sig != want {
			t.Errorf("签名不一致")
		}
		mu.Lock()
		nonces = append(nonces, received["SignatureNonce"])
		timestamps = append(timestamps, received["Timestamp"])
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"Code":"OK"}`)
	}))
	defer server.Close()
	client := &Client{
		AccessKeyID:     testDummyAccessKeyID,
		AccessKeySecret: testDummyAccessKeySecret,
		Endpoint:        server.URL + "/",
		HTTPClient:      server.Client(),
	}
	start := time.Now().UTC().Add(-time.Second)
	for i := 0; i < 2; i++ {
		if _, err := client.Call(context.Background(), "SendSms", nil); err != nil {
			t.Fatalf("Call #%d: %v", i, err)
		}
	}
	end := time.Now().UTC().Add(time.Second)
	mu.Lock()
	gotNonces := append([]string(nil), nonces...)
	gotTimestamps := append([]string(nil), timestamps...)
	mu.Unlock()
	if hits.Load() != 2 || len(gotNonces) != 2 {
		t.Fatalf("hits=%d nonces=%v", hits.Load(), gotNonces)
	}
	if gotNonces[0] == gotNonces[1] {
		t.Fatalf("两次调用的 SignatureNonce 相同：%q", gotNonces[0])
	}
	for _, nonce := range gotNonces {
		if len(nonce) != 32 {
			t.Errorf("SignatureNonce 长度 = %d (%q)，期望 32 位随机十六进制", len(nonce), nonce)
		}
		for _, r := range nonce {
			if !strings.ContainsRune("0123456789abcdef", r) {
				t.Errorf("SignatureNonce 含非十六进制字符：%q", nonce)
			}
		}
	}
	for _, stamp := range gotTimestamps {
		parsed, err := time.Parse("2006-01-02T15:04:05Z", stamp)
		if err != nil {
			t.Errorf("Timestamp %q 格式错误：%v", stamp, err)
			continue
		}
		if parsed.Before(start) || parsed.After(end) {
			t.Errorf("Timestamp %q 不在当前时间窗口内", stamp)
		}
	}
}

func TestCallValidationErrorsSendNoRequest(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"Code":"OK"}`)
	}))
	defer server.Close()
	valid := func() *Client {
		return &Client{
			AccessKeyID:     testDummyAccessKeyID,
			AccessKeySecret: testDummyAccessKeySecret,
			Endpoint:        server.URL + "/",
			HTTPClient:      server.Client(),
			nonce:           func() (string, error) { return testDummyFixedNonce, nil },
		}
	}
	cases := []struct {
		name   string
		mutate func(*Client)
		action string
		params map[string]string
	}{
		{"缺 AccessKeyID", func(c *Client) { c.AccessKeyID = "" }, "SendSms", nil},
		{"缺 AccessKeySecret", func(c *Client) { c.AccessKeySecret = "" }, "SendSms", nil},
		{"空 Action", func(c *Client) {}, "", nil},
		{"Action 含换行", func(c *Client) {}, "SendSms\r\nX-Test: 1", nil},
		{"Action 含空格", func(c *Client) {}, "Send Sms", nil},
		{"HTTP Endpoint", func(c *Client) { c.Endpoint = "http://127.0.0.1:1/" }, "SendSms", nil},
		{"Endpoint 带凭据", func(c *Client) { c.Endpoint = "https://user:pass@example.test/" }, "SendSms", nil},
		{"Endpoint 带查询串", func(c *Client) { c.Endpoint = "https://example.test/?x=1" }, "SendSms", nil},
		{"Endpoint 相对地址", func(c *Client) { c.Endpoint = "/api" }, "SendSms", nil},
		{"空参数名", func(c *Client) {}, "SendSms", map[string]string{"": "x"}},
		{"参数名含等号", func(c *Client) {}, "SendSms", map[string]string{"a=b": "x"}},
		{"参数名含控制字符", func(c *Client) {}, "SendSms", map[string]string{"a\nb": "x"}},
		{"覆盖 Version", func(c *Client) {}, "SendSms", map[string]string{"Version": "1999-01-01"}},
		{"覆盖 Action", func(c *Client) {}, "SendSms", map[string]string{"Action": "DeleteUser"}},
		{"覆盖 Signature", func(c *Client) {}, "SendSms", map[string]string{"Signature": "forged"}},
		{"覆盖 SignatureNonce", func(c *Client) {}, "SendSms", map[string]string{"SignatureNonce": "fixed"}},
		{"覆盖 Timestamp", func(c *Client) {}, "SendSms", map[string]string{"Timestamp": "1999-01-01T00:00:00Z"}},
		{"覆盖 AccessKeyId", func(c *Client) {}, "SendSms", map[string]string{"AccessKeyId": "other"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := valid()
			tc.mutate(client)
			resp, err := client.Call(context.Background(), tc.action, tc.params)
			if err == nil || resp != nil {
				t.Fatalf("Call() = (%v, %v), want error", resp, err)
			}
			if strings.Contains(err.Error(), testDummyAccessKeySecret) {
				t.Fatalf("错误包含伪造密钥：%v", err)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatalf("校验失败仍发出了 %d 次请求", hits.Load())
	}
	var nilClient *Client
	if _, err := nilClient.Call(context.Background(), "SendSms", nil); err == nil {
		t.Fatal("nil 客户端应返回错误")
	}
}

func TestAPIErrorSanitized(t *testing.T) {
	echoSecret := "test-only DUMMY/secret~*+ DO-NOT-USE"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
			return
		}
		sig := r.PostForm.Get("Signature")
		switch r.URL.Path {
		case "/json":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			message := "bad key=" + echoSecret + " encoded=" + url.QueryEscape(echoSecret) + " pct=" + testReferenceEncode(echoSecret) + " sig=" + sig + "\r\nsecond line\x00" + strings.Repeat("长", 400)
			payload := map[string]string{
				"Code":      "InvalidAccessKeyId.NotFound",
				"Message":   message,
				"RequestId": "req-error-001\n",
			}
			_ = json.NewEncoder(w).Encode(payload)
		case "/html":
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "<html>secret="+echoSecret+" sig="+sig+"</html>")
		case "/empty":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"Code":"Throttling.User","Message":"Request was denied due to request throttling."}`)
		}
	}))
	defer server.Close()
	newClient := func(endpoint string) *Client {
		return &Client{
			AccessKeyID:     testDummyAccessKeyID,
			AccessKeySecret: echoSecret,
			Endpoint:        server.URL + endpoint,
			HTTPClient:      server.Client(),
			now:             func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
			nonce:           func() (string, error) { return testDummyFixedNonce, nil },
		}
	}
	assertNoSecrets := func(t *testing.T, text, sig string) {
		t.Helper()
		for _, forbidden := range []string{echoSecret, url.QueryEscape(echoSecret), testReferenceEncode(echoSecret)} {
			if strings.Contains(text, forbidden) {
				t.Fatalf("错误泄露了密钥形式 %q：%s", forbidden, text)
			}
		}
		if sig != "" && strings.Contains(text, sig) {
			t.Fatalf("错误泄露了签名：%s", text)
		}
		if strings.ContainsAny(text, "\r\n\x00") {
			t.Fatalf("错误含控制字符：%q", text)
		}
	}

	t.Run("JSON 错误脱敏与截断", func(t *testing.T) {
		_, err := newClient("/json").Call(context.Background(), "SendSms", map[string]string{"PhoneNumber": "13800000000"})
		if err == nil {
			t.Fatal("期望错误")
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("错误类型 = %T: %v", err, err)
		}
		if apiErr.HTTPStatus != http.StatusBadRequest || apiErr.Code != "InvalidAccessKeyId.NotFound" {
			t.Fatalf("APIError = %#v", apiErr)
		}
		if apiErr.RequestID != "req-error-001" {
			t.Errorf("RequestID = %q", apiErr.RequestID)
		}
		sig := testReferenceSignature("POST", map[string]string{
			"AccessKeyId": testDummyAccessKeyID, "Action": "SendSms", "Format": "JSON",
			"RegionId": "cn-hangzhou", "SignatureMethod": "HMAC-SHA1",
			"SignatureNonce": testDummyFixedNonce, "SignatureVersion": "1.0",
			"Timestamp": testDummyTimestamp, "Version": APIVersion,
			"PhoneNumber": "13800000000",
		}, echoSecret)
		assertNoSecrets(t, err.Error(), sig)
		assertNoSecrets(t, apiErr.Message, sig)
		if len([]rune(apiErr.Message)) > maxErrorMessageRunes+1 {
			t.Errorf("Message 未截断：%d runes", len([]rune(apiErr.Message)))
		}
		if !strings.Contains(apiErr.Message, redactedMarker) {
			t.Errorf("Message 未出现脱敏标记：%q", apiErr.Message)
		}
		if !strings.Contains(apiErr.Message, "bad key=") {
			t.Errorf("Message 丢失正常诊断文本：%q", apiErr.Message)
		}
	})

	t.Run("非 JSON 错误体不回显", func(t *testing.T) {
		_, err := newClient("/html").Call(context.Background(), "SendSms", nil)
		if err == nil {
			t.Fatal("期望错误")
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.HTTPStatus != http.StatusForbidden {
			t.Fatalf("APIError = %#v, err=%v", apiErr, err)
		}
		if apiErr.Code != "" || apiErr.Message != "" {
			t.Fatalf("非 JSON 响应不应填充 Code/Message：%#v", apiErr)
		}
		if strings.Contains(err.Error(), "secret=") || strings.Contains(err.Error(), "<html>") {
			t.Fatalf("错误泄露响应体：%v", err)
		}
		assertNoSecrets(t, err.Error(), "")
	})

	t.Run("空错误体", func(t *testing.T) {
		_, err := newClient("/empty").Call(context.Background(), "SendSms", nil)
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.HTTPStatus != http.StatusServiceUnavailable {
			t.Fatalf("APIError = %#v, err=%v", apiErr, err)
		}
		if apiErr.Code != "" || apiErr.Message != "" || !strings.Contains(err.Error(), "503") {
			t.Fatalf("unexpected error: %#v / %v", apiErr, err)
		}
	})

	t.Run("通用错误码", func(t *testing.T) {
		_, err := newClient("/throttle").Call(context.Background(), "SendSms", nil)
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Code != "Throttling.User" || !strings.Contains(err.Error(), "throttling") {
			t.Fatalf("APIError = %#v, err=%v", apiErr, err)
		}
		assertNoSecrets(t, err.Error(), "")
	})
}

func TestResponseParsingErrors(t *testing.T) {
	echoSecret := "test-only DUMMY/secret~*+ DO-NOT-USE"
	cases := []struct {
		name string
		body string
	}{
		{"非法 JSON", `{"Code":"OK" secret=` + echoSecret},
		{"JSON 数组", `[{"Code":"OK"}]`},
		{"JSON null", `null`},
		{"尾部垃圾", `{"Code":"OK"} trailing`},
		{"空响应", ``},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()
			client := &Client{
				AccessKeyID:     testDummyAccessKeyID,
				AccessKeySecret: echoSecret,
				Endpoint:        server.URL + "/",
				HTTPClient:      server.Client(),
			}
			resp, err := client.Call(context.Background(), "SendSms", nil)
			if err == nil || resp != nil {
				t.Fatalf("Call() = (%v, %v), want parse error", resp, err)
			}
			if !strings.Contains(err.Error(), "JSON 解析失败") {
				t.Fatalf("unexpected error: %v", err)
			}
			if strings.Contains(err.Error(), echoSecret) || strings.Contains(err.Error(), "trailing") {
				t.Fatalf("解析错误泄露响应内容：%v", err)
			}
		})
	}
}

func TestResponseSizeLimit(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, strings.Repeat("a", maxResponseBytes+1))
	}))
	defer server.Close()
	client := &Client{
		AccessKeyID:     testDummyAccessKeyID,
		AccessKeySecret: testDummyAccessKeySecret,
		Endpoint:        server.URL + "/",
		HTTPClient:      server.Client(),
	}
	_, err := client.Call(context.Background(), "SendSms", nil)
	if err == nil {
		t.Fatal("超过响应上限应返回错误")
	}
	if !strings.Contains(err.Error(), "大小上限") {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(err.Error(), "aaaaaaaa") || strings.Contains(err.Error(), testDummyAccessKeySecret) {
		t.Fatalf("超限错误泄露响应或密钥：%v", err)
	}
}

func TestCallContextAndTimeout(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer server.Close()
	defer func() {
		close(release)
	}()
	client := &Client{
		AccessKeyID:     testDummyAccessKeyID,
		AccessKeySecret: testDummyAccessKeySecret,
		Endpoint:        server.URL + "/",
		HTTPClient:      server.Client(),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := client.Call(ctx, "SendSms", nil)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("超时应返回错误")
	}
	if !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "deadline") {
		t.Fatalf("错误未体现超时：%v", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("超时返回过慢：%v", elapsed)
	}
	// 已取消的 context 不再发请求。
	canceled, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := client.Call(canceled, "SendSms", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("预取消 context 错误 = %v", err)
	}
	if strings.Contains(err.Error(), testDummyAccessKeySecret) {
		t.Fatal("超时错误包含密钥")
	}
}

func TestCallDoesNotFollowRedirect(t *testing.T) {
	var targetHits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/target":
			targetHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"Code":"OK","Message":"redirected"}`)
		default:
			http.Redirect(w, r, "/target", http.StatusFound)
		}
	}))
	defer server.Close()
	client := &Client{
		AccessKeyID:     testDummyAccessKeyID,
		AccessKeySecret: testDummyAccessKeySecret,
		Endpoint:        server.URL + "/start",
		HTTPClient:      server.Client(),
	}
	resp, err := client.Call(context.Background(), "SendSms", nil)
	if err == nil || resp != nil {
		t.Fatalf("重定向应作为非 2xx 错误返回：%v / %v", resp, err)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != http.StatusFound {
		t.Fatalf("错误应为 HTTP 302 APIError：%#v / %v", apiErr, err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("客户端跟随了重定向，目标命中 %d 次", targetHits.Load())
	}
}

// 独立于生产代码的参考实现：仅用于核对签名测试向量与测试服务器验签。
func testReferenceEncode(value string) string {
	const unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if strings.IndexByte(unreserved, c) >= 0 {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

func testReferenceSignature(method string, params map[string]string, secret string) string {
	keys := make([]string, 0, len(params))
	for key := range params {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, testReferenceEncode(key)+"="+testReferenceEncode(params[key]))
	}
	canonical := strings.Join(parts, "&")
	toSign := strings.ToUpper(method) + "&%2F&" + testReferenceEncode(canonical)
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	_, _ = mac.Write([]byte(toSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}
