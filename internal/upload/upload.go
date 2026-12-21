// Package upload 提供博客图片上传的安全校验与内容寻址落盘。
//
// 校验顺序遵循"先限大小、再认真实类型、最后按类型完整解码/解析"：
// 只有 jpg/png/webp/gif 四种位图可通过，文件名与扩展名一律由内容决定，
// 不读取调用方提供的原始文件名，避免扩展名伪造与路径注入。
package upload

import (
	"bytes"
	"crypto/md5" // #nosec G501 -- MD5 仅用于内容寻址文件命名与秒传去重，不作安全校验和
	"encoding/hex"
	"errors"
	"fmt"
	"image/gif"
	"image/jpeg"
	"image/png"
	"net/http"
	"time"
)

const (
	// DefaultMaxBytes 为单张图片实际字节数的缺省上限（5 MiB）。
	DefaultMaxBytes int64 = 5 << 20
	// MaxImageSide 为单边像素上限，属于硬性安全水位，不提供放宽选项。
	MaxImageSide = 10000
	// MaxImagePixels 为总像素上限（宽 × 高），属于硬性安全水位。
	MaxImagePixels int64 = 25_000_000
	// UploadsPrefix 是落盘结果 Path 的固定前缀，与 PHP 版 saveImage() 返回值一致。
	UploadsPrefix = "uploads"
)

// 校验与落盘错误。调用方可用 errors.Is 区分，面向用户时应映射为统一文案，
// 不要把错误里的尺寸、MIME 或路径直接输出到生产页面。
var (
	ErrEmpty               = errors.New("upload: empty file")
	ErrTooLarge            = errors.New("upload: file exceeds size limit")
	ErrSizeMismatch        = errors.New("upload: declared size does not match actual data")
	ErrUnsupportedType     = errors.New("upload: unsupported file type")
	ErrInvalidImage        = errors.New("upload: invalid image data")
	ErrDimensionLimit      = errors.New("upload: image dimensions exceed limit")
	ErrImageTooComplex     = errors.New("upload: animated image exceeds decoding budget")
	ErrInvalidDir          = errors.New("upload: invalid target directory")
	ErrStoreFailed         = errors.New("upload: store image failed")
	ErrDestinationConflict = errors.New("upload: existing file at content-hash path does not match content")
)

// mimeExt 是唯一允许的 MIME → 规范扩展名映射（不含点）。
var mimeExt = map[string]string{
	"image/jpeg": "jpg",
	"image/png":  "png",
	"image/webp": "webp",
	"image/gif":  "gif",
}

// Options 控制图片校验与落盘的可调项。
//
// 像素上限（MaxImageSide/MaxImagePixels）不允许通过选项放宽，避免某个调用点
// 误把全站安全水位调低。
type Options struct {
	// MaxBytes 为实际字节上限；<=0 时使用 DefaultMaxBytes。
	// 调用方按场景设置（如头像 1 MiB、正文配图 2 MiB）。
	MaxBytes int64
	// Now 用于生成 uploads/YYYY/MM 目录；为 nil 时使用 time.Now()，主要便于测试。
	Now func() time.Time
}

// Image 是通过校验的图片元数据。
type Image struct {
	// MIME 为 http.DetectContentType 识别且经解码确认的真实类型。
	MIME string
	// Ext 为按 MIME 映射出的规范扩展名（不含点），不来自原始文件名。
	Ext string
	// Filename 为"内容 MD5 + 规范扩展名"，如 9e107d9d... .png。
	Filename string
	Width    int
	Height   int
	// Size 为实际字节数。
	Size int64
	// MD5 为原始字节的小写十六进制摘要，用于命名与秒传去重（不是安全校验和）。
	MD5 string
}

// Stored 是落盘后的结果：在 Image 基础上附加相对路径与是否命中秒传去重。
type Stored struct {
	Image
	// SubPath 为 uploads 根目录下的斜杠相对路径：YYYY/MM/<md5>.<ext>。
	SubPath string
	// Path 为固定以 "uploads/" 开头的斜杠相对路径，对应 PHP saveImage() 的返回值，
	// 可直接用于文章封面等只接受 uploads/ 相对路径的字段。
	Path string
	// Deduped 为 true 表示目标文件已存在且摘要一致，本次跳过了落盘写入。
	Deduped bool
}

func maxBytesOf(opts Options) int64 {
	if opts.MaxBytes <= 0 {
		return DefaultMaxBytes
	}
	return opts.MaxBytes
}

// ValidateDeclared 在 Validate 之前额外核对调用方声明的字节数（如 multipart 头部
// 或 $_FILES['size'] 一类的声明值）。声明值为负或与实际长度不等一律拒绝；
// 实际长度始终以 data 本身为准，声明值不能放宽大小上限。
func ValidateDeclared(data []byte, declaredSize int64, opts Options) (Image, error) {
	if declaredSize != int64(len(data)) {
		return Image{}, fmt.Errorf("%w: declared %d bytes, actual %d bytes", ErrSizeMismatch, declaredSize, len(data))
	}
	return Validate(data, opts)
}

// Validate 校验原始图片字节并返回可信元数据。它不写盘、不读取任何原始文件名。
//
// 校验包含：非空与实际字节上限 → http.DetectContentType 白名单 →
// 按识别出的类型调用对应解码器并校验真实宽高与像素上限 →
// 仅以内容 MD5 和规范扩展名生成 Filename。
func Validate(data []byte, opts Options) (Image, error) {
	if len(data) == 0 {
		return Image{}, ErrEmpty
	}
	maxBytes := maxBytesOf(opts)
	if int64(len(data)) > maxBytes {
		return Image{}, fmt.Errorf("%w: size %d bytes exceeds %d bytes", ErrTooLarge, len(data), maxBytes)
	}

	detected := http.DetectContentType(data)
	var (
		width, height int
		err           error
	)
	switch detected {
	case "image/jpeg":
		width, height, err = decodeJPEG(data)
	case "image/png":
		width, height, err = decodePNG(data)
	case "image/gif":
		width, height, err = decodeGIF(data)
	case "image/webp":
		width, height, err = parseWebP(data)
	default:
		// 检测结果只可能是 http 包内置的固定字符串，不含外部可控内容。
		return Image{}, fmt.Errorf("%w: %s", ErrUnsupportedType, detected)
	}
	if err != nil {
		return Image{}, err
	}
	if err := checkDimensions(width, height); err != nil {
		return Image{}, err
	}

	ext, ok := mimeExt[detected]
	if !ok {
		return Image{}, fmt.Errorf("%w: %s", ErrUnsupportedType, detected)
	}
	sum := md5.Sum(data) // #nosec G401 -- MD5 仅用于内容寻址文件命名与秒传去重，不作安全校验和
	hash := hex.EncodeToString(sum[:])
	return Image{
		MIME:     detected,
		Ext:      ext,
		Filename: hash + "." + ext,
		Width:    width,
		Height:   height,
		Size:     int64(len(data)),
		MD5:      hash,
	}, nil
}

// checkDimensions 是所有格式共用的尺寸闸门：先于任何完整解码执行，
// 防止小体积、大尺寸的压缩图片触发巨额内存分配。
func checkDimensions(width, height int) error {
	if width < 1 || height < 1 {
		return fmt.Errorf("%w: non-positive dimensions %dx%d", ErrInvalidImage, width, height)
	}
	if width > MaxImageSide || height > MaxImageSide || int64(width)*int64(height) > MaxImagePixels {
		return fmt.Errorf("%w: %dx%d exceeds %d px per side / %d total pixels",
			ErrDimensionLimit, width, height, MaxImageSide, MaxImagePixels)
	}
	return nil
}

// decodeJPEG 先做容器结构扫描确认 EOI 恰好在文件末尾，再按标准库完整解码。
func decodeJPEG(data []byte) (int, int, error) {
	if err := checkJPEGStructure(data); err != nil {
		return 0, 0, fmt.Errorf("%w: jpeg structure: %v", ErrInvalidImage, err)
	}
	cfg, err := jpeg.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return 0, 0, fmt.Errorf("%w: jpeg header: %v", ErrInvalidImage, err)
	}
	if err := checkDimensions(cfg.Width, cfg.Height); err != nil {
		return 0, 0, err
	}
	img, err := jpeg.Decode(bytes.NewReader(data))
	if err != nil {
		return 0, 0, fmt.Errorf("%w: jpeg decode: %v", ErrInvalidImage, err)
	}
	b := img.Bounds()
	if b.Min.X != 0 || b.Min.Y != 0 || b.Dx() != cfg.Width || b.Dy() != cfg.Height {
		return 0, 0, fmt.Errorf("%w: jpeg dimensions differ between header and pixels", ErrInvalidImage)
	}
	return cfg.Width, cfg.Height, nil
}

// decodePNG 调用 DecodeConfig 与完整 Decode 双重校验；标准库 PNG 解码器按块精确读取，
// 因此解码后 Reader 仍有剩余即说明 IEND 之后夹带了额外负载（polyglot），一并拒绝。
func decodePNG(data []byte) (int, int, error) {
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return 0, 0, fmt.Errorf("%w: png header: %v", ErrInvalidImage, err)
	}
	if err := checkDimensions(cfg.Width, cfg.Height); err != nil {
		return 0, 0, err
	}
	r := bytes.NewReader(data)
	img, err := png.Decode(r)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: png decode: %v", ErrInvalidImage, err)
	}
	if r.Len() != 0 {
		return 0, 0, fmt.Errorf("%w: png has %d trailing bytes after IEND", ErrInvalidImage, r.Len())
	}
	b := img.Bounds()
	if b.Min.X != 0 || b.Min.Y != 0 || b.Dx() != cfg.Width || b.Dy() != cfg.Height {
		return 0, 0, fmt.Errorf("%w: png dimensions differ between header and pixels", ErrInvalidImage)
	}
	return cfg.Width, cfg.Height, nil
}

// decodeGIF 以逻辑屏幕尺寸做像素上限判断，并在受限预算内解码所有帧。
// 仅调用 gif.Decode 只会校验首帧，构造成千上万个极小帧或超大帧的 GIF 可借此
// 绕过完整校验或耗尽内存，所以先扫描全部块结构，再按预算调用 DecodeAll。
func decodeGIF(data []byte) (int, int, error) {
	cfg, err := gif.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return 0, 0, fmt.Errorf("%w: gif header: %v", ErrInvalidImage, err)
	}
	if err := checkDimensions(cfg.Width, cfg.Height); err != nil {
		return 0, 0, err
	}
	frames, totalPixels, screenW, screenH, err := scanGIF(data)
	if err != nil {
		return 0, 0, err
	}
	if screenW != cfg.Width || screenH != cfg.Height {
		return 0, 0, fmt.Errorf("%w: gif screen size mismatch", ErrInvalidImage)
	}
	// scanGIF 已在超预算时提前返回；此处是预算的最终裁决点，先于 DecodeAll 的分配。
	if frames > MaxGIFFrames || totalPixels > MaxGIFTotalPixels {
		return 0, 0, fmt.Errorf("%w: gif frames=%d decoded-pixels=%d", ErrImageTooComplex, frames, totalPixels)
	}
	g, err := gif.DecodeAll(bytes.NewReader(data))
	if err != nil {
		return 0, 0, fmt.Errorf("%w: gif decode: %v", ErrInvalidImage, err)
	}
	if len(g.Image) != frames || g.Config.Width != cfg.Width || g.Config.Height != cfg.Height {
		return 0, 0, fmt.Errorf("%w: gif frame count or canvas differs from declared", ErrInvalidImage)
	}
	return cfg.Width, cfg.Height, nil
}
