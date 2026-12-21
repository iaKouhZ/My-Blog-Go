// Package zip 提供主题/插件包共用的安全解包与原子替换目录能力。
//
// 与 PHP 版 ZipSafe 相比，本包以扩展名白名单为默认拒绝策略，并增加条目数、
// 单条目/总展开字节、压缩比、重复路径与大小一致性校验；所有解压都发生在
// 调用方指定父目录下的全新私有临时目录中，任何错误都会整体清理该临时目录。
package zip

import (
	stdzip "archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	pathpkg "path"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// DefaultMaxEntries 为压缩包条目总数（含目录条目）缺省上限。
	DefaultMaxEntries = 512
	// DefaultMaxEntryBytes 为单个文件解压后字节数缺省上限（16 MiB）。
	DefaultMaxEntryBytes int64 = 16 << 20
	// DefaultMaxTotalBytes 为全部条目解压后总字节数缺省上限（32 MiB）。
	DefaultMaxTotalBytes int64 = 32 << 20
	// DefaultMaxCompressedBytes 为输入 zip 字节数缺省上限（10 MiB，与 PHP 上传入口一致）。
	DefaultMaxCompressedBytes int64 = 10 << 20
	// DefaultMaxCompressionRatio 为单条目 解压大小/压缩大小 的缺省上限。
	// 仅作为绝对大小上限之外的纵深防御，拦截极高压缩比的压缩炸弹。
	DefaultMaxCompressionRatio = 500.0
	// DefaultMaxPathLength 为条目名最大字节数，DefaultMaxPathDepth 为最大层级数。
	DefaultMaxPathLength = 1024
	DefaultMaxPathDepth  = 32
)

// 解包与目录替换错误。调用方可用 errors.Is 映射机器码/提示语；
// 错误文本仅用于服务端日志，不应直接展示给访客。
var (
	ErrInvalidArchive      = errors.New("zip: invalid archive")
	ErrArchiveTooLarge     = errors.New("zip: archive exceeds compressed size limit")
	ErrTooManyEntries      = errors.New("zip: too many entries")
	ErrIllegalPath         = errors.New("zip: illegal entry path")
	ErrDuplicateEntry      = errors.New("zip: duplicate entry")
	ErrPathConflict        = errors.New("zip: path conflicts with another entry")
	ErrEntryTypeDenied     = errors.New("zip: entry type not allowed")
	ErrExtensionDenied     = errors.New("zip: entry extension not allowed")
	ErrEntryTooLarge       = errors.New("zip: entry exceeds uncompressed size limit")
	ErrTotalTooLarge       = errors.New("zip: archive exceeds total uncompressed size limit")
	ErrCompressionRatio    = errors.New("zip: entry exceeds compression ratio limit")
	ErrEncrypted           = errors.New("zip: encrypted entries are not supported")
	ErrUnsupportedMethod   = errors.New("zip: unsupported compression method")
	ErrSizeMismatch        = errors.New("zip: entry data does not match declared uncompressed size")
	ErrExtractFailed       = errors.New("zip: extraction failed")
	ErrMissingRequiredFile = errors.New("zip: required file missing")
	ErrInvalidOption       = errors.New("zip: invalid option")
	ErrInvalidPath         = errors.New("zip: invalid path")
	ErrDestCreateFailed    = errors.New("zip: cannot create destination directory")
	ErrBackupFailed        = errors.New("zip: backup of existing destination failed")
	ErrSwapFailed          = errors.New("zip: swapping new directory into place failed")
	ErrBackupCleanup       = errors.New("zip: installed but failed to remove backup directory")
	ErrRemoveFailed        = errors.New("zip: remove directory failed")
)

// Options 控制解包策略。数值项 <=0 时使用对应的 Default* 常量；
// 超限的压缩包不会被截断提取，而是整体拒绝。
type Options struct {
	// MaxEntries 为条目总数上限（目录条目也计数）。
	MaxEntries int
	// MaxEntryBytes 为单个文件解压后的实际字节上限；包内声明的解压大小也按此提前拒绝。
	MaxEntryBytes int64
	// MaxTotalBytes 为所有文件解压后的累计字节上限。
	MaxTotalBytes int64
	// MaxCompressedBytes 为输入 zip 数据本身的字节上限。
	MaxCompressedBytes int64
	// MaxCompressionRatio 为单条目声明的 解压大小/压缩大小 上限；
	// 如需实质上禁用可设为很大的值（如 math.MaxFloat64）。
	MaxCompressionRatio float64
	// MaxPathLength / MaxPathDepth 限制条目名长度（字节）与目录层级。
	MaxPathLength int
	MaxPathDepth  int
	// AllowedExt 是普通文件扩展名白名单：键为小写、带点（如 ".css"）；
	// 为便于调用也接受不带点的写法（"css"）并在内部规范化。值为 false 的键忽略。
	// nil 或空映射表示拒绝所有普通文件（fail-closed），目录条目不受影响。
	AllowedExt map[string]bool
	// RequireFile 为可选的单个必需文件；RequireFiles 为可选的必需文件列表，
	// 两者合并检查。路径相对于解包结果根目录（扁平化之后），必须是允许规则下的普通文件。
	RequireFile  string
	RequireFiles []string
	// KeepWrapper 为 false（零值）时与 PHP flattenSingleSubdir 一致：若根目录仅剩
	// 一个顶层目录，则把该目录的子项上移一层并删除空壳；为 true 时保留该目录。
	KeepWrapper bool
}

// ExtractOptions 是 Options 的别名，二者完全等价，便于调用方表达"解包选项"语义。
type ExtractOptions = Options

type extractConfig struct {
	maxEntries         int
	maxEntryBytes      int64
	maxTotalBytes      int64
	maxCompressedBytes int64
	maxRatio           float64
	maxPathLength      int
	maxPathDepth       int
	allowedExt         map[string]struct{}
	required           []string
	keepWrapper        bool
}

func normalizeOptions(opts Options) (extractConfig, error) {
	cfg := extractConfig{
		maxEntries:         opts.MaxEntries,
		maxEntryBytes:      opts.MaxEntryBytes,
		maxTotalBytes:      opts.MaxTotalBytes,
		maxCompressedBytes: opts.MaxCompressedBytes,
		maxRatio:           opts.MaxCompressionRatio,
		maxPathLength:      opts.MaxPathLength,
		maxPathDepth:       opts.MaxPathDepth,
		allowedExt:         make(map[string]struct{}),
		keepWrapper:        opts.KeepWrapper,
	}
	if cfg.maxEntries <= 0 {
		cfg.maxEntries = DefaultMaxEntries
	}
	if cfg.maxEntryBytes <= 0 {
		cfg.maxEntryBytes = DefaultMaxEntryBytes
	}
	if cfg.maxTotalBytes <= 0 {
		cfg.maxTotalBytes = DefaultMaxTotalBytes
	}
	if cfg.maxCompressedBytes <= 0 {
		cfg.maxCompressedBytes = DefaultMaxCompressedBytes
	}
	if cfg.maxRatio <= 0 {
		cfg.maxRatio = DefaultMaxCompressionRatio
	}
	if cfg.maxPathLength <= 0 {
		cfg.maxPathLength = DefaultMaxPathLength
	}
	if cfg.maxPathDepth <= 0 {
		cfg.maxPathDepth = DefaultMaxPathDepth
	}

	for rawExt, enabled := range opts.AllowedExt {
		if !enabled {
			continue
		}
		ext := strings.ToLower(strings.TrimSpace(rawExt))
		if ext == "" {
			continue
		}
		if ext[0] != '.' {
			ext = "." + ext
		}
		if ext == "." {
			continue
		}
		cfg.allowedExt[ext] = struct{}{}
	}

	required := make([]string, 0, len(opts.RequireFiles)+1)
	if opts.RequireFile != "" {
		required = append(required, opts.RequireFile)
	}
	required = append(required, opts.RequireFiles...)
	seenRequired := make(map[string]bool, len(required))
	for _, raw := range required {
		if raw == "" {
			return extractConfig{}, fmt.Errorf("%w: empty required file path", ErrInvalidOption)
		}
		rel, isDir, err := parseEntryName(raw, cfg.maxPathLength, cfg.maxPathDepth)
		if err != nil || isDir {
			return extractConfig{}, fmt.Errorf("%w: invalid required file %q", ErrInvalidOption, raw)
		}
		if !seenRequired[rel] {
			seenRequired[rel] = true
			cfg.required = append(cfg.required, rel)
		}
	}
	return cfg, nil
}

// parseEntryName 校验并规范化 zip 条目名（或调用方提供的必需文件路径）。
//
// 防护映射：
//   - ".." 任意位置出现、以 "/" 开头、空段（含前导/重复斜杠）→ 路径穿越/绝对路径；
//   - 反斜杠、冒号（Windows 盘符与 NTFS ADS 流）、Unix 绝对路径前缀 → 非法路径；
//   - NUL 与其他控制字符、非法 UTF-8、Windows 禁用字符 < > " | ? * → 非法；
//   - 任一路径段以 "." 开头（隐藏文件/目录，含 .git、.htaccess、.user.ini）→ 拒绝；
//   - Windows 保留设备名（CON/NUL/COM1/LPT1 等，含带扩展名写法）与
//     段尾点/空格（Windows 会静默剥离）→ 拒绝；
//   - 超过长度/层级上限 → 拒绝。
//
// 目录条目以单个尾随 "/" 标记，返回的 rel 不带尾随斜杠，始终使用 "/"。
func parseEntryName(raw string, maxLen, maxDepth int) (rel string, isDir bool, err error) {
	if raw == "" {
		return "", false, errors.New("empty entry name")
	}
	if len(raw) > maxLen {
		return "", false, fmt.Errorf("entry name length %d exceeds limit %d", len(raw), maxLen)
	}
	if !utf8.ValidString(raw) {
		return "", false, errors.New("entry name is not valid UTF-8")
	}
	if strings.ContainsAny(raw, "\\:<>\"|?*") {
		return "", false, errors.New("entry name contains forbidden path characters")
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", false, errors.New("entry name contains control characters")
		}
	}
	// 与 PHP 版一致：任意位置出现 ".." 即拒绝（例如 a/../b、a..b）。
	if strings.Contains(raw, "..") {
		return "", false, errors.New("entry name contains '..'")
	}
	if strings.HasPrefix(raw, "/") {
		return "", false, errors.New("entry name is absolute")
	}
	name := raw
	if strings.HasSuffix(raw, "/") {
		isDir = true
		name = strings.TrimSuffix(raw, "/")
	}
	if name == "" {
		return "", false, errors.New("empty directory entry name")
	}
	segments := strings.Split(name, "/")
	if len(segments) > maxDepth {
		return "", false, fmt.Errorf("entry depth %d exceeds limit %d", len(segments), maxDepth)
	}
	for _, seg := range segments {
		if seg == "" {
			return "", false, errors.New("entry name has an empty path segment")
		}
		if seg == "." {
			return "", false, errors.New("entry name has a '.' segment")
		}
		if seg[0] == '.' {
			return "", false, errors.New("hidden files and directories are not allowed")
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return "", false, errors.New("entry name segment ends with dot or space")
		}
		if isWindowsReservedName(seg) {
			return "", false, errors.New("entry name uses a reserved device name")
		}
	}
	rel = strings.Join(segments, "/")
	// 纵深防御：经过上述规则后，本地文件路径仍必须是 filepath.IsLocal 认可的相对路径。
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		return "", false, errors.New("entry name is not a local relative path")
	}
	return rel, isDir, nil
}

// isWindowsReservedName 识别 Windows 保留设备名，保证在 Windows 上解包也不会
// 落到设备/特殊文件语义；在 Linux 上同样拒绝，保持跨平台结果一致。
func isWindowsReservedName(seg string) bool {
	base := seg
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	// 设备名比较前 Windows 会忽略尾随空格；段尾空格已被上游拒绝，这里仍保守裁剪。
	base = strings.TrimRight(base, " ")
	if base == "" {
		return false
	}
	upper := strings.ToUpper(base)
	switch upper {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$":
		return true
	}
	runes := []rune(upper)
	if len(runes) == 4 && (string(runes[:3]) == "COM" || string(runes[:3]) == "LPT") {
		d := runes[3]
		if (d >= '1' && d <= '9') || d == '¹' || d == '²' || d == '³' {
			return true
		}
	}
	return false
}

// ExtractToTemp 把 zip 数据安全解压到 parent 下新建的 ".tmp-" 临时目录并返回其路径。
//
// 安全要点：
//   - 输入大小、条目数、单条目声明/实际大小、累计展开大小与压缩比全部受限；
//   - 仅允许普通文件（扩展名命中 AllowedExt）与目录，拒绝符号链接/设备/FIFO/套接字等；
//   - 拒绝加密条目与除 Store/Deflate 之外的压缩方法；
//   - 每个文件以 O_EXCL 新建，流式复制经 io.LimitedReader 限制为"声明大小 + 1"，
//     写完后核对实际字节数必须严格等于中央目录声明值；声明与实际不符、CRC 错误、
//     解压数据损坏都会失败；
//   - 重复路径（含大小写不敏感冲突）及"文件与其下路径"冲突在落盘前拒绝；
//   - 成功后可自动扁平化唯一顶层包装目录，再检查 RequireFile/RequireFiles；
//   - 任意失败都会 RemoveAll 临时目录并返回错误（清理失败也会并入错误返回）。
//
// 成功后目录权限为 0755、文件为 0644；不保留压缩包内的时间戳/权限位。
func ExtractToTemp(data []byte, parent string, opts Options) (string, error) {
	cfg, err := normalizeOptions(opts)
	if err != nil {
		return "", err
	}
	if len(data) == 0 {
		return "", fmt.Errorf("%w: empty data", ErrInvalidArchive)
	}
	if int64(len(data)) > cfg.maxCompressedBytes {
		return "", fmt.Errorf("%w: archive is %d bytes, limit %d bytes", ErrArchiveTooLarge, len(data), cfg.maxCompressedBytes)
	}
	zr, err := stdzip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidArchive, err)
	}
	if len(zr.File) > cfg.maxEntries {
		return "", fmt.Errorf("%w: %d entries exceed limit %d", ErrTooManyEntries, len(zr.File), cfg.maxEntries)
	}
	if strings.TrimSpace(parent) == "" {
		return "", fmt.Errorf("%w: empty parent directory", ErrInvalidOption)
	}
	if err := os.MkdirAll(parent, 0o755); err != nil { // #nosec G301 -- 部署目录需 0755 供同宿主读取主题/插件静态资源，无组/其他写权限
		return "", fmt.Errorf("%w: create parent directory: %w", ErrExtractFailed, err)
	}
	tmpDir, err := os.MkdirTemp(parent, ".tmp-")
	if err != nil {
		return "", fmt.Errorf("%w: create temp directory: %w", ErrExtractFailed, err)
	}
	cleanup := func(cause error) (string, error) {
		if rmErr := os.RemoveAll(tmpDir); rmErr != nil {
			cause = errors.Join(cause, fmt.Errorf("%w: cleanup temp directory: %w", ErrExtractFailed, rmErr))
		}
		return "", cause
	}

	if err := extractEntries(zr.File, tmpDir, &cfg, uint64(len(data))); err != nil {
		return cleanup(err)
	}
	if !cfg.keepWrapper {
		if err := flattenSingleSubdir(tmpDir); err != nil {
			return cleanup(fmt.Errorf("%w: flatten wrapper directory: %w", ErrExtractFailed, err))
		}
	}
	if err := checkRequiredFiles(tmpDir, cfg.required); err != nil {
		return cleanup(err)
	}
	if err := os.Chmod(tmpDir, 0o755); err != nil { // #nosec G302 -- 解包目录需 0755 供同宿主读取静态资源，无组/其他写权限
		return cleanup(fmt.Errorf("%w: set temp directory permissions: %w", ErrExtractFailed, err))
	}
	return tmpDir, nil
}

func extractEntries(files []*stdzip.File, tmpDir string, cfg *extractConfig, archiveSize uint64) error {
	// 通过 os.Root 把条目落盘限制在临时目录内，避免依赖已校验的相对路径直接拼接。
	root, err := os.OpenRoot(tmpDir)
	if err != nil {
		return fmt.Errorf("%w: open temp directory: %w", ErrExtractFailed, err)
	}
	defer root.Close()
	seen := make(map[string]bool, len(files))    // 显式条目名（小写）→ 已出现
	fileSet := make(map[string]bool, len(files)) // 已登记普通文件（小写）
	dirSet := make(map[string]bool, len(files))  // 已登记目录（显式或作为前缀隐式出现）
	var totalDeclared, totalActual int64

	for idx, f := range files {
		if idx >= cfg.maxEntries {
			return fmt.Errorf("%w: more than %d entries", ErrTooManyEntries, cfg.maxEntries)
		}
		rel, isDir, err := parseEntryName(f.Name, cfg.maxPathLength, cfg.maxPathDepth)
		if err != nil {
			return fmt.Errorf("%w: entry %q: %v", ErrIllegalPath, f.Name, err)
		}
		if f.Flags&(0x1|0x40|0x2000) != 0 {
			return fmt.Errorf("%w: entry %q flags=%#x", ErrEncrypted, rel, f.Flags)
		}
		if f.Method != stdzip.Store && f.Method != stdzip.Deflate {
			return fmt.Errorf("%w: entry %q uses method %d", ErrUnsupportedMethod, rel, f.Method)
		}

		// 类型校验：既看 Go 解析出的 fs.FileMode，也直接检查 Unix 高 16 位原始类型，
		// 避免伪造 CreatorVersion 绕过；无论创建者操作系统是什么，特殊类型一律拒绝。
		mode := f.Mode()
		modeType := mode & fs.ModeType
		rawType := uint32(f.ExternalAttrs>>16) & 0xF000
		if rawType != 0 && rawType != 0x8000 && rawType != 0x4000 {
			return fmt.Errorf("%w: entry %q has special Unix mode type %#o", ErrEntryTypeDenied, rel, rawType)
		}
		if modeType != 0 && modeType != fs.ModeDir {
			return fmt.Errorf("%w: entry %q has special file type %v", ErrEntryTypeDenied, rel, modeType)
		}
		if rawType == 0x4000 && !isDir {
			return fmt.Errorf("%w: entry %q declares directory mode without trailing slash", ErrEntryTypeDenied, rel)
		}
		if rawType == 0x8000 && isDir {
			return fmt.Errorf("%w: directory entry %q declares regular-file mode", ErrEntryTypeDenied, rel)
		}
		if modeType == fs.ModeDir && !isDir {
			return fmt.Errorf("%w: entry %q declares directory attributes without trailing slash", ErrEntryTypeDenied, rel)
		}

		lower := strings.ToLower(rel)
		if seen[lower] {
			return fmt.Errorf("%w: entry %q", ErrDuplicateEntry, rel)
		}
		segments := strings.Split(rel, "/")
		for i := 1; i < len(segments); i++ {
			prefix := strings.ToLower(strings.Join(segments[:i], "/"))
			if fileSet[prefix] {
				return fmt.Errorf("%w: entry %q is nested under regular file %q", ErrPathConflict, rel, prefix)
			}
		}
		addParentDirs := func() {
			for i := 1; i < len(segments); i++ {
				dirSet[strings.ToLower(strings.Join(segments[:i], "/"))] = true
			}
		}

		if isDir {
			if fileSet[lower] {
				return fmt.Errorf("%w: directory entry %q conflicts with a regular file", ErrPathConflict, rel)
			}
			if f.UncompressedSize64 != 0 || f.CompressedSize64 != 0 {
				return fmt.Errorf("%w: directory entry %q carries data sizes %d/%d", ErrSizeMismatch, rel, f.UncompressedSize64, f.CompressedSize64)
			}
			seen[lower] = true
			dirSet[lower] = true
			addParentDirs()
			full := filepath.Join(tmpDir, filepath.FromSlash(rel))
			if err := ensureDirPerm(tmpDir, full, 0o755); err != nil {
				return fmt.Errorf("%w: set permissions for directory %q: %w", ErrExtractFailed, rel, err)
			}
			continue
		}

		if dirSet[lower] {
			return fmt.Errorf("%w: file entry %q conflicts with a directory", ErrPathConflict, rel)
		}
		ext := strings.ToLower(pathpkg.Ext(rel))
		if _, ok := cfg.allowedExt[ext]; !ok {
			return fmt.Errorf("%w: entry %q (extension %q)", ErrExtensionDenied, rel, ext)
		}

		declared := f.UncompressedSize64
		compressed := f.CompressedSize64
		if compressed > archiveSize {
			return fmt.Errorf("%w: entry %q declared compressed size %d exceeds archive size", ErrInvalidArchive, rel, compressed)
		}
		if declared > math.MaxInt64 {
			return fmt.Errorf("%w: entry %q declares %d bytes, limit %d", ErrEntryTooLarge, rel, declared, cfg.maxEntryBytes)
		}
		declaredBytes := int64(declared)
		if declaredBytes > cfg.maxEntryBytes {
			return fmt.Errorf("%w: entry %q declares %d bytes, limit %d", ErrEntryTooLarge, rel, declaredBytes, cfg.maxEntryBytes)
		}
		if declaredBytes > cfg.maxTotalBytes-totalDeclared {
			return fmt.Errorf("%w: entry %q declares %d bytes, remaining total budget %d", ErrTotalTooLarge, rel, declaredBytes, cfg.maxTotalBytes-totalDeclared)
		}
		if declaredBytes > 0 {
			if compressed == 0 {
				return fmt.Errorf("%w: entry %q declares %d bytes with zero compressed size", ErrSizeMismatch, rel, declaredBytes)
			}
			ratio := float64(declared) / float64(compressed)
			if ratio > cfg.maxRatio {
				return fmt.Errorf("%w: entry %q ratio %.1f exceeds %.1f", ErrCompressionRatio, rel, ratio, cfg.maxRatio)
			}
		}
		totalDeclared += declaredBytes

		seen[lower] = true
		fileSet[lower] = true
		addParentDirs()
		full := filepath.Join(tmpDir, filepath.FromSlash(rel))
		if err := ensureDirPerm(tmpDir, filepath.Dir(full), 0o755); err != nil {
			return fmt.Errorf("%w: create parent directory for %q: %w", ErrExtractFailed, rel, err)
		}
		written, err := writeEntry(f, root, rel, declaredBytes)
		if err != nil {
			return fmt.Errorf("entry %q: %w", rel, err)
		}
		totalActual += written
		if totalActual > cfg.maxTotalBytes {
			return fmt.Errorf("%w: extracted total %d bytes exceeds limit %d", ErrTotalTooLarge, totalActual, cfg.maxTotalBytes)
		}
	}
	return nil
}

// writeEntry 在 root 限定的临时目录内以 O_EXCL 新建目标文件并流式复制解压数据。
//
// LimitedReader 只放行 declared+1 字节：若实际数据更长，会在 declared+1 处被截停并
// 由 n != declared 判定为 ErrSizeMismatch；若更短或解压/CRC 失败，同样以实际写入
// 字节数与 copyErr 分类返回。任何情况下都先关闭解压流与目标文件再返回错误，
// 以便调用方在 Windows 上也能删除临时目录。
func writeEntry(f *stdzip.File, root *os.Root, rel string, declared int64) (int64, error) {
	rc, err := f.Open()
	if err != nil {
		return 0, fmt.Errorf("%w: open entry stream: %v", ErrExtractFailed, err)
	}
	// 固定 0644 供同宿主读取静态资源（无组/其他写权限），不保留压缩包内声明的权限位。
	dst, err := root.OpenFile(filepath.FromSlash(rel), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		closeErr := rc.Close()
		cause := fmt.Errorf("%w: create file: %w", ErrExtractFailed, err)
		if closeErr != nil {
			return 0, errors.Join(cause, closeErr)
		}
		return 0, cause
	}
	lr := &io.LimitedReader{R: rc, N: declared + 1}
	n, copyErr := io.Copy(dst, lr)
	chmodErr := dst.Chmod(0o644)
	closeDstErr := dst.Close()
	closeRCErr := rc.Close()

	if n != declared {
		cause := fmt.Errorf("%w: wrote %d bytes, declared %d bytes", ErrSizeMismatch, n, declared)
		var extras []error
		if copyErr != nil {
			extras = append(extras, fmt.Errorf("copy: %w", copyErr))
		}
		if chmodErr != nil {
			extras = append(extras, chmodErr)
		}
		if closeDstErr != nil {
			extras = append(extras, closeDstErr)
		}
		if closeRCErr != nil {
			extras = append(extras, closeRCErr)
		}
		return n, errors.Join(append([]error{cause}, extras...)...)
	}
	if copyErr != nil {
		// 解压流报错。archive/zip 在不同 Go 版本中会把"实际数据越过声明大小"表现为
		// 返回 ErrFormat/io.ErrUnexpectedEOF 且丢弃已读计数，因此这两类错误也归类为
		// 声明大小与实际不符；其余（如 CRC/校验和不符、损坏的 deflate 流）按解压失败处理。
		var cause error
		if errors.Is(copyErr, stdzip.ErrFormat) || errors.Is(copyErr, io.ErrUnexpectedEOF) {
			cause = fmt.Errorf("%w: stream reports unexpected data size: %w", ErrSizeMismatch, copyErr)
		} else {
			cause = fmt.Errorf("%w: stream verification failed: %w", ErrExtractFailed, copyErr)
		}
		var extras []error
		if chmodErr != nil {
			extras = append(extras, chmodErr)
		}
		if closeDstErr != nil {
			extras = append(extras, closeDstErr)
		}
		if closeRCErr != nil {
			extras = append(extras, closeRCErr)
		}
		return n, errors.Join(append([]error{cause}, extras...)...)
	}
	var errs []error
	if chmodErr != nil {
		errs = append(errs, fmt.Errorf("%w: set file permissions: %v", ErrExtractFailed, chmodErr))
	}
	if closeDstErr != nil {
		errs = append(errs, fmt.Errorf("%w: close file: %v", ErrExtractFailed, closeDstErr))
	}
	if closeRCErr != nil {
		errs = append(errs, fmt.Errorf("%w: close entry stream: %v", ErrExtractFailed, closeRCErr))
	}
	return n, errors.Join(errs...)
}

// ensureDirPerm 在 root 内创建 dir 并把 root 之下的每一级目录显式 chmod 到 perm，
// 避免进程 umask（如 077）让隐式父目录的实际权限与约定的 0755 不一致。
func ensureDirPerm(root, dir string, perm fs.FileMode) error {
	if err := os.MkdirAll(dir, perm); err != nil {
		return err
	}
	rel, err := filepath.Rel(root, dir)
	if err != nil {
		return err
	}
	if rel == "." {
		return os.Chmod(root, perm)
	}
	current := root
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		if err := os.Chmod(current, perm); err != nil {
			return err
		}
	}
	return nil
}

// flattenSingleSubdir 复刻 PHP flattenSingleSubdir：仅当根目录只有一个条目且为目录时，
// 把该目录的直接子项上移一层后删除空壳；只扁平化一次，不递归剥多层包装。
func flattenSingleSubdir(dir string) error {
	items, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(items) != 1 || !items[0].IsDir() {
		return nil
	}
	sub := filepath.Join(dir, items[0].Name())
	children, err := os.ReadDir(sub)
	if err != nil {
		return err
	}
	for _, child := range children {
		if err := os.Rename(filepath.Join(sub, child.Name()), filepath.Join(dir, child.Name())); err != nil {
			return err
		}
	}
	return os.Remove(sub)
}

func checkRequiredFiles(tmpDir string, required []string) error {
	for _, rel := range required {
		full := filepath.Join(tmpDir, filepath.FromSlash(rel))
		fi, err := os.Lstat(full)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("%w: %s", ErrMissingRequiredFile, rel)
			}
			return fmt.Errorf("%w: %s: %v", ErrMissingRequiredFile, rel, err)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: %s is not a regular file", ErrMissingRequiredFile, rel)
		}
	}
	return nil
}

// renamePath 供测试注入重命名失败以覆盖回滚分支；生产环境始终指向 os.Rename。
var renamePath = os.Rename

// SwapIn 把已校验的临时目录 tmp 替换到最终目录 dest，语义对齐 PHP ZipSafe::swapIn：
//
//   - dest 不存在：直接 rename(tmp, dest)；失败则清理 tmp 并返回 ErrDestCreateFailed。
//   - dest 已存在且为目录：先把旧目录 rename 到同父目录下随机 ".bak-" 备份，
//     再把 tmp rename 为 dest；第二步失败时把备份 rename 回 dest 完成回滚并清理 tmp。
//     回滚本身失败时保留备份目录并在错误中给出其位置，绝不删除唯一的旧副本。
//   - dest 存在但不是目录：中止，绝不替换，清理 tmp 并返回 ErrDestCreateFailed。
//   - 替换成功后删除备份；备份删除失败返回 ErrBackupCleanup（此时新目录已就位）。
//
// tmp 与 dest 必须位于同一卷/同一父目录（如 themes/.tmp-* → themes/<slug>），
// 这样 rename 才是原子的；跨卷 rename 会失败并走回滚路径。dest 不能是文件系统根。
func SwapIn(tmp, dest string) error {
	if strings.TrimSpace(tmp) == "" || strings.TrimSpace(dest) == "" {
		return fmt.Errorf("%w: empty tmp or dest path", ErrInvalidPath)
	}
	absTmp, err := filepath.Abs(tmp)
	if err != nil {
		return fmt.Errorf("%w: resolve source: %w", ErrSwapFailed, err)
	}
	absDest, err := filepath.Abs(dest)
	if err != nil {
		return fmt.Errorf("%w: resolve destination: %w", ErrSwapFailed, err)
	}
	if isFilesystemRoot(absDest) {
		return fmt.Errorf("%w: refusing to replace filesystem root %q", ErrInvalidPath, absDest)
	}
	if absTmp == absDest {
		return fmt.Errorf("%w: source and destination are the same directory", ErrInvalidPath)
	}
	tmpInfo, err := os.Lstat(absTmp)
	if err != nil || !tmpInfo.IsDir() {
		return fmt.Errorf("%w: source %q is missing or not a directory", ErrSwapFailed, absTmp)
	}
	cleanupTmp := func(cause error) error {
		if rmErr := RemoveDir(absTmp); rmErr != nil {
			return errors.Join(cause, rmErr)
		}
		return cause
	}

	parent := filepath.Dir(absDest)
	// 父目录允许是受信任部署路径中的符号链接（如 themes 指向数据盘），
	// 但 dest 本身必须用 Lstat 检查，绝不替换符号链接。
	parentInfo, err := os.Stat(parent)
	if err != nil || !parentInfo.IsDir() {
		return cleanupTmp(fmt.Errorf("%w: parent directory of destination is missing", ErrDestCreateFailed))
	}
	existingInfo, err := os.Lstat(absDest)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if renameErr := renamePath(absTmp, absDest); renameErr != nil {
			return cleanupTmp(fmt.Errorf("%w: %w", ErrDestCreateFailed, renameErr))
		}
		return nil
	case err != nil:
		return cleanupTmp(fmt.Errorf("%w: inspect destination: %w", ErrSwapFailed, err))
	}
	if !existingInfo.IsDir() {
		return cleanupTmp(fmt.Errorf("%w: destination exists and is not a directory", ErrDestCreateFailed))
	}

	backup, err := uniqueBackupPath(parent)
	if err != nil {
		return cleanupTmp(fmt.Errorf("%w: allocate backup path: %w", ErrBackupFailed, err))
	}
	if renameErr := renamePath(absDest, backup); renameErr != nil {
		return cleanupTmp(fmt.Errorf("%w: %w", ErrBackupFailed, renameErr))
	}
	if renameErr := renamePath(absTmp, absDest); renameErr != nil {
		swapErr := fmt.Errorf("%w: %w", ErrSwapFailed, renameErr)
		if rbErr := renamePath(backup, absDest); rbErr != nil {
			// 回滚失败：旧目录仍完整保存在 backup，必须保留并显式报告位置。
			return cleanupTmp(errors.Join(swapErr, fmt.Errorf("%w: rollback failed, backup kept at %s: %w", ErrBackupFailed, backup, rbErr)))
		}
		return cleanupTmp(swapErr)
	}
	if rmErr := RemoveDir(backup); rmErr != nil {
		return fmt.Errorf("%w: %w", ErrBackupCleanup, rmErr)
	}
	return nil
}

func uniqueBackupPath(parent string) (string, error) {
	for i := 0; i < 16; i++ {
		var raw [8]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return "", err
		}
		candidate := filepath.Join(parent, ".bak-"+hex.EncodeToString(raw[:]))
		if _, err := os.Lstat(candidate); errors.Is(err, fs.ErrNotExist) {
			return candidate, nil
		} else if err != nil {
			return "", err
		}
	}
	return "", errors.New("too many backup name collisions")
}

func isFilesystemRoot(abs string) bool {
	if abs == string(os.PathSeparator) || abs == "." {
		return true
	}
	vol := filepath.VolumeName(abs)
	return vol != "" && abs == vol+string(os.PathSeparator)
}

// RemoveDir 递归删除指定目录（或路径），用于清理临时目录/丢弃的解包结果。
// 不存在的路径视为成功；出于误删防护，空路径、当前目录及文件系统根一律拒绝。
func RemoveDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("%w: empty path", ErrInvalidPath)
	}
	cleaned := filepath.Clean(dir)
	if cleaned == "." || cleaned == ".." {
		return fmt.Errorf("%w: refusing to remove %q", ErrInvalidPath, dir)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("%w: resolve path: %w", ErrRemoveFailed, err)
	}
	if isFilesystemRoot(abs) {
		return fmt.Errorf("%w: refusing to remove filesystem root %q", ErrInvalidPath, abs)
	}
	if err := os.RemoveAll(abs); err != nil {
		return fmt.Errorf("%w: %w", ErrRemoveFailed, err)
	}
	return nil
}
