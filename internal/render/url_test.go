package render

import "testing"

func TestIsSafeURL(t *testing.T) {
	safe := []string{
		"/relative/path",
		"relative/path",
		"./a.png",
		"../a.png",
		"#fragment",
		"?q=1&x=2",
		"//cdn.example/a.png",
		"http://example.com",
		"https://example.com/a?b=1#c",
		"HTTP://EXAMPLE.COM/path",
		"HtTpS://Example.com/Path",
		"/a%20b",
		"http%3A%2F%2Fexample.com",
		"%68%74%74%70%73%3A%2F%2Fexample.com",
		"https://example.com/a%0ab",
		"foo/bar:baz",
		"dir/file:name",
		"/\\evil.example/x",
		"a+b/c@d",
		"examples/100%25.txt",
		"examples/100%zz.txt",
		"//",
	}
	for _, in := range safe {
		if !IsSafeURL(in) {
			t.Errorf("IsSafeURL(%q) = false, want true", in)
		}
	}

	unsafe := []string{
		"",
		"   ",
		"\x00",
		"javascript:alert(1)",
		"JavaScript:alert(1)",
		" javascript:alert(1)",
		"\tjavascript:alert(1)",
		"java\tscript:alert(1)",
		"java\nscript:alert(1)",
		"java\rscript:alert(1)",
		"java\x00script:alert(1)",
		"\x7fjavascript:alert(1)",
		"java\x0bscript:alert(1)",
		"%20javascript:alert(1)",
		"%09javascript:alert(1)",
		"%0ajavascript:alert(1)",
		"java%09script:alert(1)",
		"java%0Ascript:alert(1)",
		"java%00script:alert(1)",
		"%6a%61%76%61%73%63%72%69%70%74:alert(1)",
		"%256a%2561%2576%2561%2573%2563%2572%2569%2570%2574:alert(1)",
		"%25256a%252561%252576%252561%252573%252563%252572%252569%252570%252574:alert(1)",
		"&Tab;javascript:alert(1)",
		"java&#x09;ascript:alert(1)",
		"java&#9;script:alert(1)",
		"&#106;avascript:alert(1)",
		"&#x6a;avascript:alert(1)",
		"javascript&colon;alert(1)",
		"javascript&#58;alert(1)",
		"vbscript:msgbox(1)",
		"VBScript:msgbox(1)",
		"data:text/html,<script>alert(1)</script>",
		"DATA:image/png;base64,AAAA",
		"mailto:someone@example.com",
		"tel:+123456",
		"ftp://example.com/a",
		"file:///etc/passwd",
		"blob:https://example.com/uuid",
		"foo:bar",
		"http:example.com",
		"https:/example.com",
		"http%3Aexample.com",
	}
	for _, in := range unsafe {
		if IsSafeURL(in) {
			t.Errorf("IsSafeURL(%q) = true, want false", in)
		}
	}
}

func TestIsExternalImageURL(t *testing.T) {
	external := []string{
		"https://cdn.example/a.png",
		"http://cdn.example/a.png",
		"HTTP://CDN.EXAMPLE/A.PNG",
		"//cdn.example/a.png",
		`\\cdn.example\a.png`,
		"%2f%2fcdn.example/a.png",
		"%2F%2Fcdn.example/a.png",
		"%5c%5ccdn.example/a.png",
		"https%3A%2F%2Fcdn.example%2Fa.png",
		"https%3a%2f%2fcdn.example%2fa.png",
		"//cdn.example/a.png?next=https://x.example",
		"mailto:someone@example.com",
		"javascript:alert(1)",
		"data:image/png;base64,AAAA",
		"ftp://cdn.example/a.png",
		`C:\images\a.png`,
		"a:b",
	}
	for _, in := range external {
		if !IsExternalImageURL(in) {
			t.Errorf("IsExternalImageURL(%q) = false, want true", in)
		}
	}

	local := []string{
		"",
		"   ",
		"/img/a.png",
		"img/a.png",
		"./img/a.png",
		"../img/a.png",
		"images/a.png?x=1#y",
		"%2fimg/a.png",
		"img%5ca.png",
		`\cdn.example/a.png`,
		"%5Ccdn.example%5Ca.png",
		"foo/bar:baz",
		"a/b:c",
		" /img/a.png",
	}
	for _, in := range local {
		if IsExternalImageURL(in) {
			t.Errorf("IsExternalImageURL(%q) = true, want false", in)
		}
	}
}
