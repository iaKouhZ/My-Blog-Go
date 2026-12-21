package upload

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/color/palette"
	"image/gif"
	"image/jpeg"
	"image/png"
	"testing"
)

// 以下真实图片样本由 Pillow(libwebp/libjpeg) 生成后固化为 base64，避免测试依赖外部编码器。
// WebP 覆盖：简单有损 VP8、VP8X+ALPH+VP8、简单无损 VP8L（含/不含 alpha）、动画 VP8X+ANIM+ANMF、
// 以及带 ICCP/EXIF/XMP 元数据的扩展格式；JPEG 为多扫描段的渐进式样本。
const (
	fixtureWebPLossyRGB     = "UklGRkoAAABXRUJQVlA4ID4AAAAQAgCdASoIAAYAAUAmJbACdLcAAWlDBZrgAP799sIjHaVqdcb0PZn2Oa7z1vDqemn/x2+rD/LQ9PZT/bQAAA=="
	fixtureWebPLossyRGBA    = "UklGRngAAABXRUJQVlA4WAoAAAAQAAAABwAABQAAQUxQSBMAAAABD/DA/4iIIBBIZJJZb/qI/kfOAFZQOCA+AAAAEAIAnQEqCAAGAAFAJiWwAnS3AAFpQwWa4AD+/fbCIx2lanXG9D2Z9jmu89eM9/am//HbyG/5aHp7Kf7aAAA="
	fixtureWebPLosslessRGB  = "UklGRjAAAABXRUJQVlA4TCMAAAAvB0ABALmM6H/sIqL/ASEB4YL/dyULxIIp3hdGcxETAK7pBgA="
	fixtureWebPLosslessRGBA = "UklGRkgAAABXRUJQVlA4TDsAAAAvB0ABELmM6H/sIqL/AQVt2zChEP5w2x0IYsEU94WxuRCQJD0Pn6tN24CZ0nMIIUsiit9PEk80cF8hAAA="
	fixtureWebPAnim         = "UklGRjABAABXRUJQVlA4WAoAAAASAAAABQAABQAAQU5JTQYAAAAAAAAAAABBTk1GjAAAAAAAAAAAAAUAAAUAAMgAAAJBTFBIEwAAAAEP8D/AiIggFkxDIGPoLaL/sRYAVlA4IFgAAABQAQCdASoGAAYAAUAmJbAABHQAAP7ut//9lPoH9e/+yD/7FY/9V//8+q6Bp7rH+8VKif/eKlb3+8VK3u/66ng75o9+PYDhlP//g1mHb/spb+P2ajtAAAAAQU5NRnAAAAAAAAAAAAAFAAAFAABkAAAAVlA4IFgAAABUAQCdASoGAAYAAAAmJbAABHQAAP7ut//9lPoH9e/+yD/7FY/9V//8+q6Bp7rH+8VKif/eKlb3+8VK3u/66ng75o9+PYDhlP//g1mHb/spb+P2ajtAAAAA"
	fixtureWebPMeta         = "UklGRiABAABXRUJQVlA4WAoAAAAsAAAABwAABQAASUNDUIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAFZQOCA8AAAAMAIAnQEqCAAGAAFAJiWoAnS3AKMABKOCoEAA/v32wiMdoNOGgsbs0b2m8Nsdhn/8dms/5bVtk4H7sAAARVhJRiIAAABNTQAqAAAACAABAQ8AAgAAAAcAAAAaAAAAAE15QmxvZwAAWE1QIAwAAAA8eDp4bXBtZXRhLz4="
	fixtureJPEGProgressive  = "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/2wBDAQkJCQwLDBgNDRgyIRwhMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjL/wgARCAAYACADASIAAhEBAxEB/8QAGQABAQEAAwAAAAAAAAAAAAAABQADAQQG/8QAGAEBAAMBAAAAAAAAAAAAAAAAAgADBAX/2gAMAwEAAhADEAAAAfPrJopB4KcHJiXV/V6yVGf/xAAaEAACAwEBAAAAAAAAAAAAAAACAwAEEQES/9oACAEBAAEFAlV4KYS/ACmCmAjgiebyxXCDcZtm3Yb1VeCnZ//EAB0RAAIDAAIDAAAAAAAAAAAAAAEDAAIEERIhMUH/2gAIAQMBAT8BQ0AdrQ6Ga29qjx8mldFK4oPczEz/xAAdEQACAgIDAQAAAAAAAAAAAAABAgADBBMRIzGB/9oACAECAQE/AbMnjqqiuxGqn6ZqSoAIPZl2MoVB4Z//xAAhEAACAgAFBQAAAAAAAAAAAAAAAQIRAxIhMWEQEyIycv/aAAgBAQAGPwIpFL2ZSKRbM05KK5Zu5fKPDCilzqdtYsqW+XS+nB//xAAfEAACAgIBBQAAAAAAAAAAAAAAAREhMVFBYXGBwdH/2gAIAQEAAT8hw0RUXs4g0cImorZFRexiVSRPMBxMS7GLdThr2Oh9KJifwKqrOazwdExUh//aAAwDAQACAAMAAAAQmVCe/8QAHREBAAICAgMAAAAAAAAAAAAAAQARIVExQWGh0f/aAAgBAwEBPxC0FBmXCIwKeNvl+ahEJantqnt97jss/8QAHREAAgEFAQEAAAAAAAAAAAAAAREhADFBUXFhsf/aAAgBAgEBPxB582JGPB7s47ZFyRg+A62c8uQ+iTNzCyezRm017KUc3X//xAAfEAEAAQUAAwEBAAAAAAAAAAABEQAhMUFhUXHxgcH/2gAIAQEAAT8Q+bVh0PCo58ElfY/z5Vh0PKrDoDVRFpz3nukiBaTYhWDE+70NkKBiJlsItkXNO8CSiT5kbMWil1axBSLMSQje5/RAWIbp0RxzNf/Z"
)

func mustBase64(t *testing.T, s string) []byte {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	return data
}

func sampleNRGBA(w, h int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetNRGBA(x, y, color.NRGBA{
				R: uint8(x*37 + y*11),
				G: uint8(y*53 + x*3),
				B: uint8((x + y) * 29),
				A: 255,
			})
		}
	}
	return img
}

func makePNG(t *testing.T, w, h int) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, sampleNRGBA(w, h)); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func makeJPEG(t *testing.T, w, h int) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, sampleNRGBA(w, h), &jpeg.Options{Quality: 78}); err != nil {
		t.Fatalf("encode jpeg: %v", err)
	}
	return buf.Bytes()
}

func makeGIF(t *testing.T, w, h, frames int) []byte {
	t.Helper()
	pal := color.Palette(palette.Plan9)
	g := &gif.GIF{Config: image.Config{ColorModel: pal, Width: w, Height: h}}
	for i := 0; i < frames; i++ {
		frame := image.NewPaletted(image.Rect(0, 0, w, h), pal)
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				frame.SetColorIndex(x, y, uint8(pal.Index(color.RGBA{
					R: uint8(x*23 + i*61),
					G: uint8(y*41 + i*17),
					B: uint8((x ^ y) * 19),
					A: 255,
				})))
			}
		}
		g.Image = append(g.Image, frame)
		g.Delay = append(g.Delay, 10)
		g.Disposal = append(g.Disposal, gif.DisposalNone)
	}
	var buf bytes.Buffer
	if err := gif.EncodeAll(&buf, g); err != nil {
		t.Fatalf("encode gif: %v", err)
	}
	return buf.Bytes()
}

// craftPNGHeader 只生成签名 + 带正确 CRC 的 IHDR。用于验证尺寸闸门在任何像素解码前生效。
func craftPNGHeader(t *testing.T, width, height uint32) []byte {
	t.Helper()
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:4], width)
	binary.BigEndian.PutUint32(ihdr[4:8], height)
	ihdr[8] = 8 // bit depth
	ihdr[9] = 2 // truecolor
	var buf bytes.Buffer
	buf.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	length := make([]byte, 4)
	binary.BigEndian.PutUint32(length, uint32(len(ihdr)))
	buf.Write(length)
	chunkTypeAndData := append([]byte("IHDR"), ihdr...)
	buf.Write(chunkTypeAndData)
	crc := make([]byte, 4)
	binary.BigEndian.PutUint32(crc, crc32.ChecksumIEEE(chunkTypeAndData))
	buf.Write(crc)
	return buf.Bytes()
}

func TestValidateStdlibFormats(t *testing.T) {
	cases := []struct {
		name     string
		data     []byte
		wantMIME string
		wantExt  string
		wantW    int
		wantH    int
	}{
		{"png", makePNG(t, 32, 20), "image/png", "png", 32, 20},
		{"jpeg", makeJPEG(t, 32, 20), "image/jpeg", "jpg", 32, 20},
		{"gif_static", makeGIF(t, 24, 16, 1), "image/gif", "gif", 24, 16},
		{"gif_animated", makeGIF(t, 24, 16, 3), "image/gif", "gif", 24, 16},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			img, err := Validate(tc.data, Options{})
			if err != nil {
				t.Fatalf("Validate returned error: %v", err)
			}
			sum := md5.Sum(tc.data)
			wantMD5 := hex.EncodeToString(sum[:])
			if img.MIME != tc.wantMIME || img.Ext != tc.wantExt {
				t.Errorf("MIME/Ext = %q/%q, want %q/%q", img.MIME, img.Ext, tc.wantMIME, tc.wantExt)
			}
			if img.Width != tc.wantW || img.Height != tc.wantH {
				t.Errorf("dimensions = %dx%d, want %dx%d", img.Width, img.Height, tc.wantW, tc.wantH)
			}
			if img.MD5 != wantMD5 {
				t.Errorf("MD5 = %s, want %s", img.MD5, wantMD5)
			}
			if img.Size != int64(len(tc.data)) {
				t.Errorf("Size = %d, want %d", img.Size, len(tc.data))
			}
			if img.Filename != wantMD5+"."+tc.wantExt {
				t.Errorf("Filename = %q, want %q", img.Filename, wantMD5+"."+tc.wantExt)
			}
			// 声明大小与实际一致时应通过。
			img2, err := ValidateDeclared(tc.data, int64(len(tc.data)), Options{})
			if err != nil {
				t.Fatalf("ValidateDeclared exact size: %v", err)
			}
			if img2 != img {
				t.Errorf("ValidateDeclared metadata differs from Validate")
			}
		})
	}
}

func TestValidateRealWebPFixtures(t *testing.T) {
	cases := []struct {
		name    string
		b64     string
		wantW   int
		wantH   int
		wantMIM string
	}{
		{"lossy_rgb", fixtureWebPLossyRGB, 8, 6, "image/webp"},
		{"lossy_rgba", fixtureWebPLossyRGBA, 8, 6, "image/webp"},
		{"lossless_rgb", fixtureWebPLosslessRGB, 8, 6, "image/webp"},
		{"lossless_rgba", fixtureWebPLosslessRGBA, 8, 6, "image/webp"},
		{"animated", fixtureWebPAnim, 6, 6, "image/webp"},
		{"metadata", fixtureWebPMeta, 8, 6, "image/webp"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := mustBase64(t, tc.b64)
			img, err := Validate(data, Options{})
			if err != nil {
				t.Fatalf("Validate(%s) error: %v", tc.name, err)
			}
			if img.MIME != tc.wantMIM || img.Ext != "webp" {
				t.Errorf("MIME/Ext = %q/%q", img.MIME, img.Ext)
			}
			if img.Width != tc.wantW || img.Height != tc.wantH {
				t.Errorf("dimensions = %dx%d, want %dx%d", img.Width, img.Height, tc.wantW, tc.wantH)
			}
			sum := md5.Sum(data)
			if img.MD5 != hex.EncodeToString(sum[:]) || img.Filename != img.MD5+".webp" {
				t.Errorf("hash/filename mismatch: %q %q", img.MD5, img.Filename)
			}
		})
	}
}

func TestValidateProgressiveJPEGFixture(t *testing.T) {
	data := mustBase64(t, fixtureJPEGProgressive)
	img, err := Validate(data, Options{})
	if err != nil {
		t.Fatalf("Validate progressive JPEG: %v", err)
	}
	if img.MIME != "image/jpeg" || img.Ext != "jpg" || img.Width != 32 || img.Height != 24 {
		t.Errorf("unexpected progressive JPEG metadata: %+v", img)
	}
	// 渐进式 JPEG 的扫描段之后继续出现非 EOI 标记是合法的；只有 EOI 后追加数据才应拒绝。
	if _, err := Validate(append(append([]byte(nil), data...), []byte("<script>alert(1)</script>")...), Options{}); !errors.Is(err, ErrInvalidImage) {
		t.Errorf("progressive JPEG with trailing HTML payload: err=%v, want ErrInvalidImage", err)
	}
}

func TestValidateRejectsUnsupportedContent(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{"html_doctype", []byte("<!DOCTYPE html><html><body><script>alert(1)</script></body></html>")},
		{"html_plain", []byte("<html><head><title>x</title></head><body>hi</body></html>")},
		{"html_leading_spaces", []byte("   \n\t<html><body>hello</body></html>")},
		{"svg_xml", []byte(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)},
		{"svg_plain", []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><circle r="10"/></svg>`)},
		{"svg_doctype", []byte(`<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd"><svg></svg>`)},
		{"plain_text", []byte("just some text, definitely not an image")},
		{"pdf", []byte("%PDF-1.4\n1 0 obj\n<<>>\nendobj\n")},
		{"zip", []byte("PK\x03\x04 this is not an allowed image")},
		{"bmp_not_whitelisted", append([]byte("BM"), make([]byte, 64)...)},
		{"script_tag", []byte("<script>alert(1)</script>")},
		{"json", []byte(`{"mime":"image/png","data":"AAAA"}`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			img, err := Validate(tc.data, Options{})
			if err == nil {
				t.Fatalf("Validate accepted unsupported content as %+v", img)
			}
			if !errors.Is(err, ErrUnsupportedType) {
				t.Errorf("error = %v, want ErrUnsupportedType", err)
			}
		})
	}
}

func TestValidateRejectsDisguisedImages(t *testing.T) {
	// 仅前缀像图片、后续是 HTML/SVG 的伪造内容必须被完整解码拒绝。
	cases := []struct {
		name string
		data []byte
	}{
		{"gif_header_html", []byte("GIF89a<html><body><script>alert(1)</script></body></html>")},
		{"gif_header_svg", []byte("GIF89a<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>")},
		{"png_signature_html", append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, []byte("<html><script>alert(1)</script></html>")...)},
		{"jpeg_signature_html", append([]byte{0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10}, []byte("JFIF\x00<html><script>alert(1)</script></html>")...)},
		{"jpeg_soi_html", []byte("\xFF\xD8\xFF\xE0<html><script>alert(1)</script>")},
		{"webp_riff_html", append([]byte("RIFF\x10\x00\x00\x00WEBP"), []byte("<html><script>alert(1)</script></html>")...)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			img, err := Validate(tc.data, Options{})
			if err == nil {
				t.Fatalf("Validate accepted disguised content as %+v", img)
			}
			if !errors.Is(err, ErrInvalidImage) && !errors.Is(err, ErrUnsupportedType) && !errors.Is(err, ErrDimensionLimit) {
				t.Errorf("unexpected error class: %v", err)
			}
		})
	}
}

func TestValidateRejectsTrailingPolyglotPayload(t *testing.T) {
	payload := []byte("<html><body><script>alert(document.domain)</script></body></html>")
	cases := []struct {
		name string
		data []byte
	}{
		{"png_trailing_html", append(makePNG(t, 12, 10), payload...)},
		{"jpeg_trailing_html", append(makeJPEG(t, 12, 10), payload...)},
		{"gif_trailing_html", append(makeGIF(t, 12, 10, 1), payload...)},
		{"gif_animated_trailing_script", append(makeGIF(t, 12, 10, 2), []byte("<script>alert(1)</script>")...)},
		{"webp_lossy_trailing_html", append(mustBase64(t, fixtureWebPLossyRGB), payload...)},
		{"webp_anim_trailing_html", append(mustBase64(t, fixtureWebPAnim), payload...)},
		{"png_trailing_nul", append(makePNG(t, 8, 8), 0)},
		{"jpeg_trailing_single_byte", append(makeJPEG(t, 8, 8), 'x')},
		{"gif_trailing_nul", append(makeGIF(t, 8, 8, 1), 0)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if img, err := Validate(tc.data, Options{}); err == nil {
				t.Fatalf("Validate accepted trailing payload as %+v", img)
			} else if !errors.Is(err, ErrInvalidImage) && !errors.Is(err, ErrUnsupportedType) {
				t.Errorf("error = %v, want ErrInvalidImage/ErrUnsupportedType", err)
			}
		})
	}
}

func TestValidateRejectsTruncatedImages(t *testing.T) {
	full := []struct {
		name string
		data []byte
	}{
		{"png", makePNG(t, 20, 16)},
		{"jpeg", makeJPEG(t, 20, 16)},
		{"gif", makeGIF(t, 20, 16, 1)},
		{"gif_anim", makeGIF(t, 20, 16, 2)},
		{"webp_lossy", mustBase64(t, fixtureWebPLossyRGB)},
		{"webp_lossy_alpha", mustBase64(t, fixtureWebPLossyRGBA)},
		{"webp_lossless", mustBase64(t, fixtureWebPLosslessRGBA)},
		{"webp_anim", mustBase64(t, fixtureWebPAnim)},
		{"webp_meta", mustBase64(t, fixtureWebPMeta)},
	}
	for _, tc := range full {
		for _, cut := range []int{1, len(tc.data) / 3, len(tc.data) / 2, len(tc.data) - 1} {
			if cut <= 0 || cut >= len(tc.data) {
				continue
			}
			t.Run(tc.name, func(t *testing.T) {
				img, err := Validate(tc.data[:cut], Options{})
				if err == nil {
					t.Fatalf("Validate accepted %s truncated to %d/%d bytes as %+v", tc.name, cut, len(tc.data), img)
				}
				if !errors.Is(err, ErrInvalidImage) && !errors.Is(err, ErrUnsupportedType) {
					t.Errorf("error = %v, want ErrInvalidImage", err)
				}
			})
		}
	}
}

func TestValidateEmptyAndSizeLimits(t *testing.T) {
	if DefaultMaxBytes != 5*1024*1024 {
		t.Fatalf("DefaultMaxBytes = %d, want 5 MiB", DefaultMaxBytes)
	}
	for _, data := range [][]byte{nil, {}} {
		if _, err := Validate(data, Options{}); !errors.Is(err, ErrEmpty) {
			t.Errorf("Validate(empty) = %v, want ErrEmpty", err)
		}
	}
	pngData := makePNG(t, 16, 16)
	if _, err := Validate(pngData, Options{MaxBytes: int64(len(pngData))}); err != nil {
		t.Errorf("exact MaxBytes should pass: %v", err)
	}
	if _, err := Validate(pngData, Options{MaxBytes: int64(len(pngData)) - 1}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("MaxBytes-1 = %v, want ErrTooLarge", err)
	}
	// 超过缺省 5 MiB 的输入必须在任何解码/解析前被拒绝；只需构造该长度的前缀即可。
	big := make([]byte, DefaultMaxBytes+1)
	copy(big, pngData)
	if _, err := Validate(big, Options{}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over default limit = %v, want ErrTooLarge", err)
	}
	if _, err := Validate(big, Options{MaxBytes: -1}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("non-positive MaxBytes must fall back to default: %v", err)
	}
}

func TestValidateDeclaredSizeMismatch(t *testing.T) {
	pngData := makePNG(t, 16, 16)
	actual := int64(len(pngData))
	for _, declared := range []int64{actual + 1, actual - 1, actual + 1024, 0, -5} {
		if _, err := ValidateDeclared(pngData, declared, Options{}); !errors.Is(err, ErrSizeMismatch) {
			t.Errorf("declared=%d: err=%v, want ErrSizeMismatch", declared, err)
		}
	}
	// 声明值不能放宽实际字节上限：声明虽然与实际一致，但超过 MaxBytes 仍必须拒绝。
	if _, err := ValidateDeclared(pngData, actual, Options{MaxBytes: actual - 1}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("declared exact but over MaxBytes: err=%v, want ErrTooLarge", err)
	}
	// 实际超限时，即使声明值恰好等于实际长度也必须先被大小闸门拒绝。
	big := make([]byte, DefaultMaxBytes+1)
	if _, err := ValidateDeclared(big, int64(len(big)), Options{}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("oversized exact declaration: err=%v, want ErrTooLarge", err)
	}
}

func TestValidateDimensionLimitsWithoutHugeAllocation(t *testing.T) {
	// 这些 PNG 只有 33 字节（签名 + IHDR），若先解码会分配巨量内存；必须在配置阶段拒绝。
	cases := []struct {
		name string
		data []byte
	}{
		{"width_over", craftPNGHeader(t, 10001, 1)},
		{"height_over", craftPNGHeader(t, 1, 10001)},
		{"product_over_exact_side", craftPNGHeader(t, 10000, 2501)},
		{"product_over_balanced", craftPNGHeader(t, 5001, 5000)},
		{"product_over_huge", craftPNGHeader(t, 60000, 60000)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			img, err := Validate(tc.data, Options{})
			if err == nil {
				t.Fatalf("Validate accepted oversized image as %+v", img)
			}
			if !errors.Is(err, ErrDimensionLimit) {
				t.Errorf("error = %v, want ErrDimensionLimit", err)
			}
		})
	}
	// 零尺寸/非法 PNG 头必须被判为无效图片。
	for _, data := range [][]byte{craftPNGHeader(t, 0, 10), craftPNGHeader(t, 10, 0), craftPNGHeader(t, 0, 0)} {
		if _, err := Validate(data, Options{}); !errors.Is(err, ErrInvalidImage) {
			t.Errorf("zero-dimension PNG: error = %v, want ErrInvalidImage", err)
		}
	}
	// 边界值本身合法：10000x2500 = 2500 万像素；真正的完整解码由真实样本覆盖。
	if err := checkDimensions(10000, 2500); err != nil {
		t.Errorf("boundary 10000x2500 should be allowed: %v", err)
	}
	for _, dims := range [][2]int{{10000, 2501}, {10001, 2500}, {5001, 5000}, {0, 1}, {-1, 1}} {
		if err := checkDimensions(dims[0], dims[1]); err == nil {
			t.Errorf("checkDimensions(%d,%d) unexpectedly passed", dims[0], dims[1])
		}
	}
}

func craftGIFScreen(width, height uint16) []byte {
	// "GIF89a" + 逻辑屏幕 + 全局色表标志(2 色) + 背景/宽高比 + 6 字节色表。
	data := make([]byte, 0, 19)
	data = append(data, "GIF89a"...)
	data = binary.LittleEndian.AppendUint16(data, width)
	data = binary.LittleEndian.AppendUint16(data, height)
	data = append(data, 0x80, 0, 0)             // 有全局色表、2 色、背景索引、宽高比
	data = append(data, 0, 0, 0, 255, 255, 255) // 黑、白两项色表
	return data
}

func TestValidateGIFDimensionAndStructureLimits(t *testing.T) {
	for _, dims := range [][2]uint16{{10001, 1}, {1, 10001}, {10000, 2501}, {65535, 65535}} {
		data := craftGIFScreen(dims[0], dims[1])
		if _, err := Validate(data, Options{}); !errors.Is(err, ErrDimensionLimit) {
			t.Errorf("GIF screen %dx%d: error = %v, want ErrDimensionLimit", dims[0], dims[1], err)
		}
	}
	// 帧矩形越出逻辑屏幕：标准库解码器也会拒绝，但必须在分配/解码前由结构扫描拦下。
	badFrame := craftGIFScreen(10, 10)
	badFrame = append(badFrame, 0x2C, 0, 0, 0, 0, 20, 0, 10, 0, 0, 2, 1, 0, 0)
	if _, err := Validate(badFrame, Options{}); !errors.Is(err, ErrInvalidImage) {
		t.Errorf("GIF frame beyond screen: error = %v, want ErrInvalidImage", err)
	}
	// 缺少尾标记。
	noTrailer := craftGIFScreen(10, 10)
	if _, err := Validate(noTrailer, Options{}); !errors.Is(err, ErrInvalidImage) {
		t.Errorf("GIF missing trailer/image: error = %v, want ErrInvalidImage", err)
	}
	// 帧数为 MaxGIFFrames+1 的极小动画必须在不调用 DecodeAll 的情况下被预算拒绝。
	total := MaxGIFFrames + 1
	webSafe := color.Palette(palette.WebSafe)
	g := &gif.GIF{Config: image.Config{ColorModel: webSafe, Width: 1, Height: 1}}
	for i := 0; i < total; i++ {
		frame := image.NewPaletted(image.Rect(0, 0, 1, 1), webSafe)
		frame.SetColorIndex(0, 0, uint8(i%len(webSafe)))
		g.Image = append(g.Image, frame)
		g.Delay = append(g.Delay, 0)
	}
	var buf bytes.Buffer
	if err := gif.EncodeAll(&buf, g); err != nil {
		t.Fatalf("encode many-frame gif: %v", err)
	}
	if _, err := Validate(buf.Bytes(), Options{}); !errors.Is(err, ErrImageTooComplex) {
		t.Errorf("GIF with %d frames: error = %v, want ErrImageTooComplex", total, err)
	}
	// 同尺寸但帧数在预算内的极小动画应正常通过。
	small := makeGIF(t, 4, 4, 3)
	if _, err := Validate(small, Options{}); err != nil {
		t.Errorf("small animated GIF rejected: %v", err)
	}
}

func TestJPEGStructureEdgeCases(t *testing.T) {
	valid := makeJPEG(t, 16, 12)
	if err := checkJPEGStructure(valid); err != nil {
		t.Fatalf("valid JPEG rejected by structure walker: %v", err)
	}
	if _, err := Validate(append([]byte{}, valid[:len(valid)-2]...), Options{}); err == nil {
		t.Errorf("JPEG without EOI accepted")
	}
	// 在 EOI 后追加一个 FF D9 也不能算作结尾，因为原 EOI 后已有尾随字节。
	if _, err := Validate(append(append([]byte{}, valid...), 0xFF, 0xD9), Options{}); err == nil {
		t.Errorf("JPEG with trailing EOI accepted")
	}
}

func FuzzValidateNeverPanics(f *testing.F) {
	seedWebP, err := base64.StdEncoding.DecodeString(fixtureWebPLossyRGBA)
	if err != nil {
		f.Fatalf("decode WebP fuzz seed: %v", err)
	}
	f.Add([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	f.Add(seedWebP)
	f.Add([]byte("GIF89a<html>"))
	f.Fuzz(func(t *testing.T, data []byte) {
		// 仅要求任意输入不 panic、不突破大小/像素闸门；通过校验的结果必须元数据自洽。
		img, err := Validate(data, Options{MaxBytes: 64 << 10})
		if err != nil {
			return
		}
		if img.Width < 1 || img.Height < 1 || img.Width > MaxImageSide || img.Height > MaxImageSide ||
			int64(img.Width)*int64(img.Height) > MaxImagePixels {
			t.Fatalf("validated image violates dimension limits: %+v", img)
		}
		if img.Filename != img.MD5+"."+img.Ext || img.Size != int64(len(data)) {
			t.Fatalf("inconsistent metadata: %+v", img)
		}
	})
}
