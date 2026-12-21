package zip

import (
	stdzip "archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type zipEntry struct {
	name  string
	body  []byte
	store bool
	mode  fs.FileMode
	setup func(*stdzip.FileHeader)
}

func buildZip(t *testing.T, entries ...zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := stdzip.NewWriter(&buf)
	for i, e := range entries {
		method := uint16(stdzip.Deflate)
		if e.store {
			method = stdzip.Store
		}
		fh := &stdzip.FileHeader{
			Name:     e.name,
			Method:   method,
			Modified: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		}
		if e.mode != 0 {
			fh.SetMode(e.mode)
		}
		if e.setup != nil {
			e.setup(fh)
		}
		w, err := zw.CreateHeader(fh)
		if err != nil {
			t.Fatalf("zip entry %d (%q): CreateHeader: %v", i, e.name, err)
		}
		if len(e.body) > 0 {
			if _, err := w.Write(e.body); err != nil {
				t.Fatalf("zip entry %d (%q): Write: %v", i, e.name, err)
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip writer: %v", err)
	}
	return buf.Bytes()
}

func allowExts(exts ...string) map[string]bool {
	m := make(map[string]bool, len(exts))
	for _, e := range exts {
		m[e] = true
	}
	return m
}

func assertParentEmpty(t *testing.T, parent string) {
	t.Helper()
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", parent, err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("parent %s not empty after failure, leftovers: %v", parent, names)
	}
}

func assertEntries(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	got := make([]string, 0, len(entries))
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if len(got) != len(want) {
		t.Fatalf("entries in %s = %v, want %v", dir, got, want)
	}
	for _, w := range want {
		found := false
		for _, g := range got {
			if g == w {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("entries in %s = %v, want %v", dir, got, want)
		}
	}
}

func expectExtractFail(t *testing.T, parent string, data []byte, opts Options, want error) {
	t.Helper()
	tmp, err := ExtractToTemp(data, parent, opts)
	if err == nil {
		t.Fatalf("ExtractToTemp unexpectedly succeeded with %s", tmp)
	}
	if want != nil && !errors.Is(err, want) {
		t.Errorf("ExtractToTemp error = %v, want errors.Is(%v)", err, want)
	}
	assertParentEmpty(t, parent)
}

func TestExtractToTempValidFlattenAndKeepWrapper(t *testing.T) {
	parent := t.TempDir()
	entries := []zipEntry{
		{name: "my-theme/", mode: fs.ModeDir | 0o755},
		{name: "my-theme/style.css", body: []byte("body{color:#123}")},
		{name: "my-theme/assets/app.js", body: []byte("console.log('ok');"), store: true},
		{name: "my-theme/assets/", mode: fs.ModeDir | 0o750}, // 声明的权限不应被保留
		{name: "my-theme/langs/zh.json", body: []byte(`{"ok":"好"}`)},
		{name: "my-theme/templates/index.html", body: []byte("<h1>hi</h1>")},
		{name: "my-theme/empty.css", body: nil},
		{name: "my-theme/assets/logo.PNG", body: mustDecodeBase64(t, "iVBORw0KGgo="), store: true},
	}
	data := buildZip(t, entries...)
	opts := Options{
		AllowedExt:   allowExts("css", "js", "json", "html", "png"),
		RequireFile:  "style.css",
		RequireFiles: []string{"langs/zh.json", "templates/index.html", "assets/app.js"},
	}
	tmp, err := ExtractToTemp(data, parent, opts)
	if err != nil {
		t.Fatalf("ExtractToTemp valid zip: %v", err)
	}
	if filepath.Dir(tmp) != parent || !strings.HasPrefix(filepath.Base(tmp), ".tmp-") {
		t.Fatalf("temp dir %q not created directly under %q with .tmp- prefix", tmp, parent)
	}
	assertEntries(t, parent, filepath.Base(tmp))
	checkFile := func(rel, want string) {
		t.Helper()
		got, err := os.ReadFile(filepath.Join(tmp, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read extracted %s: %v", rel, err)
		}
		if string(got) != want {
			t.Errorf("content of %s = %q, want %q", rel, got, want)
		}
	}
	checkFile("style.css", "body{color:#123}")
	checkFile("assets/app.js", "console.log('ok');")
	checkFile("langs/zh.json", `{"ok":"好"}`)
	checkFile("templates/index.html", "<h1>hi</h1>")
	checkFile("empty.css", "")
	// 唯一顶层包装目录被扁平化摘除；子目录结构保留；原始大小写保持不变。
	if _, err := os.Lstat(filepath.Join(tmp, "my-theme")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("wrapper directory should have been flattened away, stat err=%v", err)
	}
	assertEntries(t, tmp, "assets", "empty.css", "langs", "style.css", "templates")
	assertEntries(t, filepath.Join(tmp, "assets"), "app.js", "logo.PNG")
	if fi, err := os.Stat(filepath.Join(tmp, "style.css")); err != nil {
		t.Fatalf("stat extracted file: %v", err)
	} else if runtimeIsUnix() && fi.Mode().Perm() != 0o644 {
		t.Errorf("extracted file mode = %o, want 644 (archive mode must not be preserved)", fi.Mode().Perm())
	}
	if fi, err := os.Stat(filepath.Join(tmp, "assets")); err != nil {
		t.Fatalf("stat extracted dir: %v", err)
	} else if runtimeIsUnix() && fi.Mode().Perm() != 0o755 {
		t.Errorf("extracted dir mode = %o, want 755 (declared 750 must not be preserved)", fi.Mode().Perm())
	}
	if fi, err := os.Stat(tmp); err != nil {
		t.Fatalf("stat temp dir: %v", err)
	} else if runtimeIsUnix() && fi.Mode().Perm() != 0o755 {
		t.Errorf("temp dir mode = %o, want 755", fi.Mode().Perm())
	}
	if err := RemoveDir(tmp); err != nil {
		t.Fatalf("RemoveDir temp: %v", err)
	}
	assertParentEmpty(t, parent)

	// KeepWrapper=true 时保留唯一顶层目录，必需文件路径相应包含包装目录。
	keepTmp, err := ExtractToTemp(data, parent, Options{
		AllowedExt:  allowExts("css", "js", "json", "html", "png"),
		RequireFile: "my-theme/style.css",
		KeepWrapper: true,
	})
	if err != nil {
		t.Fatalf("ExtractToTemp KeepWrapper: %v", err)
	}
	assertEntries(t, keepTmp, "my-theme")
	if _, err := os.Stat(filepath.Join(keepTmp, "my-theme", "style.css")); err != nil {
		t.Errorf("wrapper kept but style.css missing: %v", err)
	}
	if err := RemoveDir(keepTmp); err != nil {
		t.Fatalf("RemoveDir keepTmp: %v", err)
	}
	assertParentEmpty(t, parent)

	// 扩展名白名单键可用不带点/大写的写法；文件扩展名比较大小写不敏感。
	upperExt := buildZip(t, zipEntry{name: "style.CSS", body: []byte("body{}")})
	tmp2, err := ExtractToTemp(upperExt, parent, Options{AllowedExt: map[string]bool{"css": true}, RequireFile: "style.CSS"})
	if err != nil {
		t.Fatalf("uppercase extension with normalized whitelist: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmp2, "style.CSS")); err != nil {
		t.Errorf("uppercase extension file missing: %v", err)
	}
	if err := RemoveDir(tmp2); err != nil {
		t.Fatalf("RemoveDir tmp2: %v", err)
	}
}

func runtimeIsUnix() bool {
	return os.PathSeparator == '/'
}

func mustDecodeBase64(t *testing.T, s string) []byte {
	t.Helper()
	out, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("decode base64 test fixture: %v", err)
	}
	return out
}

func TestExtractToTempNoWrapper(t *testing.T) {
	parent := t.TempDir()
	data := buildZip(t,
		zipEntry{name: "style.css", body: []byte("a{}")},
		zipEntry{name: "assets/app.js", body: []byte("b()"), store: true},
	)
	tmp, err := ExtractToTemp(data, parent, Options{AllowedExt: allowExts("css", "js"), RequireFile: "style.css"})
	if err != nil {
		t.Fatalf("ExtractToTemp: %v", err)
	}
	assertEntries(t, tmp, "assets", "style.css")
	assertEntries(t, filepath.Join(tmp, "assets"), "app.js")
	if err := RemoveDir(tmp); err != nil {
		t.Fatalf("RemoveDir: %v", err)
	}

	// 根目录有两个顶层条目时不扁平化任何一层。
	noFlatten := buildZip(t,
		zipEntry{name: "wrapper/style.css", body: []byte("a{}")},
		zipEntry{name: "README.md", body: []byte("# hi")},
	)
	tmp2, err := ExtractToTemp(noFlatten, parent, Options{AllowedExt: allowExts("css", "md")})
	if err != nil {
		t.Fatalf("ExtractToTemp two roots: %v", err)
	}
	assertEntries(t, tmp2, "README.md", "wrapper")
	if _, err := os.Stat(filepath.Join(tmp2, "wrapper", "style.css")); err != nil {
		t.Errorf("wrapper should not be flattened when another root entry exists: %v", err)
	}
	if err := RemoveDir(tmp2); err != nil {
		t.Fatalf("RemoveDir: %v", err)
	}
	assertParentEmpty(t, parent)
}

func TestExtractToTempRejectsIllegalPaths(t *testing.T) {
	longName := "theme/" + strings.Repeat("a", 1030) + ".css"
	deepName := "theme/" + strings.Repeat("d/", 33) + "x.css"
	cases := []struct {
		name string
		raw  string
	}{
		{"parent_traversal", "../evil.css"},
		{"nested_traversal", "theme/../../evil.css"},
		{"middle_traversal", "theme/../evil.css"},
		{"absolute_unix", "/abs/evil.css"},
		{"double_slash_unc", "//server/share/evil.css"},
		{"backslash", `theme\evil.css`},
		{"unc_backslash", `\\server\share\evil.css`},
		{"windows_drive_absolute", "C:/evil.css"},
		{"windows_drive_relative", "C:evil.css"},
		{"ntfs_ads_colon", "theme/file.css:stream"},
		{"hidden_file", "theme/.hidden.css"},
		{"hidden_root_file", ".htaccess"},
		{"hidden_git_dir", "theme/.git/config.json"},
		{"dot_segment", "theme/./a.css"},
		{"double_slash_inside", "theme//a.css"},
		{"double_dot_substring", "theme/a..b.css"}, // 与 PHP ZipSafe 一致，任意位置出现 ".." 即拒绝
		{"trailing_dot_segment", "theme/file.css."},
		{"trailing_space_segment", "theme/file.css "},
		{"reserved_con", "theme/CON.css"},
		{"reserved_nul_lower_ext", "theme/nul.txt"},
		{"reserved_com1", "theme/COM1.js"},
		{"reserved_lpt9", "theme/LPT9.css"},
		{"reserved_aux_with_space_dot", "theme/AUX .css"},
		{"too_long_name", longName},
		{"too_deep", deepName},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			data := buildZip(t, zipEntry{name: tc.raw, body: []byte("x"), store: true})
			expectExtractFail(t, parent, data, Options{AllowedExt: allowExts("css", "js", "json", "txt")}, ErrIllegalPath)
		})
	}
	// NUL 与其他控制字符：标准库在读取阶段也可能先行拒绝，统一要求失败并清理干净。
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"nul_byte", "theme/a\x00b.css"},
		{"control_char", "theme/a\x01b.css"},
		{"del_char", "theme/a\x7fb.css"},
		{"newline", "theme/a\nb.css"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			// 有些控制字符会让 zip.Writer 自身报错，此时视为“不可构造该样本”，但仍需确认失败无残留。
			var buf bytes.Buffer
			zw := stdzip.NewWriter(&buf)
			fh := &stdzip.FileHeader{Name: tc.raw, Method: stdzip.Store}
			w, err := zw.CreateHeader(fh)
			if err == nil {
				_, err = w.Write([]byte("x"))
			}
			if err == nil {
				err = zw.Close()
			}
			if err != nil {
				t.Skipf("standard zip.Writer refuses to construct this entry: %v", err)
			}
			expectExtractFail(t, parent, buf.Bytes(), Options{AllowedExt: allowExts("css")}, ErrIllegalPath)
		})
	}
}

func TestExtractToTempRejectsSpecialTypesAndFlags(t *testing.T) {
	cases := []struct {
		name  string
		entry zipEntry
		want  error
	}{
		{
			"unix_symlink",
			zipEntry{name: "theme/link.css", body: []byte("/etc/passwd"), store: true, mode: fs.ModeSymlink | 0o777},
			ErrEntryTypeDenied,
		},
		{
			"unix_named_pipe",
			zipEntry{name: "theme/pipe.css", body: []byte("x"), store: true, mode: fs.ModeNamedPipe | 0o644},
			ErrEntryTypeDenied,
		},
		{
			"unix_socket",
			zipEntry{name: "theme/sock.css", body: []byte("x"), store: true, mode: fs.ModeSocket | 0o644},
			ErrEntryTypeDenied,
		},
		{
			"unix_block_device",
			zipEntry{name: "theme/blk.css", body: []byte("x"), store: true, mode: fs.ModeDevice | 0o600},
			ErrEntryTypeDenied,
		},
		{
			"unix_char_device",
			zipEntry{name: "theme/chr.css", body: []byte("x"), store: true, mode: fs.ModeDevice | fs.ModeCharDevice | 0o600},
			ErrEntryTypeDenied,
		},
		{
			"raw_symlink_mode_with_dos_creator",
			zipEntry{name: "theme/rawlink.css", body: []byte("/etc/passwd"), store: true, setup: func(fh *stdzip.FileHeader) {
				fh.CreatorVersion = 20 // 低字节版本号，高字节 0 = FAT/DOS
				fh.ExternalAttrs = uint32(0xA1FF)<<16 | 0x20
			}},
			ErrEntryTypeDenied,
		},
		{
			"directory_declares_regular_file_mode",
			zipEntry{name: "theme/dir.css/", store: true, setup: func(fh *stdzip.FileHeader) {
				fh.SetMode(fs.FileMode(0)) // Unix 普通文件类型 0x8000，但名字以 / 结尾
			}},
			ErrEntryTypeDenied,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			data := buildZip(t, tc.entry)
			expectExtractFail(t, parent, data, Options{AllowedExt: allowExts("css")}, tc.want)
		})
	}

	// 加密条目：在合法压缩包中央目录上置通用标志 bit0，必须在打开流之前拒绝。
	parent := t.TempDir()
	base := buildZip(t, zipEntry{name: "theme/a.css", body: []byte("x"), store: true})
	encrypted := patchCentralOR(t, base, 8, 0x1)
	expectExtractFail(t, parent, encrypted, Options{AllowedExt: allowExts("css")}, ErrEncrypted)

	// 非常规压缩方法（中央目录 method=12 BZIP2）：仅允许 Store(0)/Deflate(8)。
	unsupported := patchCentralUint32(t, base, 10, 12)
	expectExtractFail(t, parent, unsupported, Options{AllowedExt: allowExts("css")}, ErrUnsupportedMethod)

	// 声明非零解压大小但压缩大小为 0：明显伪造的头部，直接拒绝。
	zeroCompressed := patchCentralUint32(t, base, 20, 0)
	expectExtractFail(t, parent, zeroCompressed, Options{AllowedExt: allowExts("css")}, ErrSizeMismatch)
}

func centralDirIndex(t *testing.T, data []byte) int {
	t.Helper()
	idx := bytes.LastIndex(data, []byte{'P', 'K', 0x01, 0x02})
	if idx < 0 || idx+46 > len(data) {
		t.Fatalf("central directory header not found in %d-byte archive", len(data))
	}
	return idx
}

func patchCentralUint32(t *testing.T, data []byte, fieldOffset int, value uint32) []byte {
	t.Helper()
	out := append([]byte(nil), data...)
	idx := centralDirIndex(t, out)
	binary.LittleEndian.PutUint32(out[idx+fieldOffset:idx+fieldOffset+4], value)
	return out
}

func patchCentralOR(t *testing.T, data []byte, fieldOffset int, bits uint32) []byte {
	t.Helper()
	out := append([]byte(nil), data...)
	idx := centralDirIndex(t, out)
	old := binary.LittleEndian.Uint32(out[idx+fieldOffset : idx+fieldOffset+4])
	binary.LittleEndian.PutUint32(out[idx+fieldOffset:idx+fieldOffset+4], old|bits)
	return out
}

func TestExtractToTempSizeAndBombLimits(t *testing.T) {
	allowCSS := Options{AllowedExt: allowExts("css")}

	t.Run("declared_header_oversized", func(t *testing.T) {
		parent := t.TempDir()
		base := buildZip(t, zipEntry{name: "theme/a.css", body: []byte("hello")})
		// 只改中央目录声明的解压大小（1 GiB）；不得据此分配给内存或落盘。
		lying := patchCentralUint32(t, base, 24, 1<<30)
		expectExtractFail(t, parent, lying, allowCSS, ErrEntryTooLarge)
	})
	t.Run("per_entry_limit", func(t *testing.T) {
		parent := t.TempDir()
		data := buildZip(t, zipEntry{name: "theme/a.css", body: []byte("abcd"), store: true})
		opts := Options{AllowedExt: allowExts("css"), MaxEntryBytes: 3}
		expectExtractFail(t, parent, data, opts, ErrEntryTooLarge)
	})
	t.Run("total_declared_limit", func(t *testing.T) {
		parent := t.TempDir()
		data := buildZip(t,
			zipEntry{name: "theme/a.css", body: []byte("abcd"), store: true},
			zipEntry{name: "theme/b.css", body: []byte("efgh"), store: true},
		)
		opts := Options{AllowedExt: allowExts("css"), MaxTotalBytes: 5}
		expectExtractFail(t, parent, data, opts, ErrTotalTooLarge)
	})
	t.Run("lying_header_more_data_than_declared", func(t *testing.T) {
		parent := t.TempDir()
		body := bytes.Repeat([]byte("A"), 4096)
		base := buildZip(t, zipEntry{name: "theme/bomb.css", body: body})
		// 头部声明仅 32 字节，但 deflate 流实际展开 4096 字节。
		lying := patchCentralUint32(t, base, 24, 32)
		expectExtractFail(t, parent, lying, allowCSS, ErrSizeMismatch)
	})
	t.Run("lying_header_less_data_than_declared", func(t *testing.T) {
		parent := t.TempDir()
		body := bytes.Repeat([]byte("B"), 4096)
		base := buildZip(t, zipEntry{name: "theme/short.css", body: body})
		// 头部声明 8192 字节，实际 deflate 流只有 4096 字节。
		lying := patchCentralUint32(t, base, 24, 8192)
		expectExtractFail(t, parent, lying, allowCSS, ErrSizeMismatch)
	})
	t.Run("lying_header_zero_declared_nonempty_actual", func(t *testing.T) {
		parent := t.TempDir()
		base := buildZip(t, zipEntry{name: "theme/nonempty.css", body: []byte("abcd"), store: true})
		lying := patchCentralUint32(t, base, 24, 0)
		expectExtractFail(t, parent, lying, allowCSS, ErrSizeMismatch)
	})
	t.Run("default_ratio_rejects_zero_bomb", func(t *testing.T) {
		parent := t.TempDir()
		body := make([]byte, 1<<20) // 1 MiB 全零，deflate 压缩到约 1 KiB，压缩比约 1000
		data := buildZip(t, zipEntry{name: "theme/zeros.css", body: body})
		expectExtractFail(t, parent, data, allowCSS, ErrCompressionRatio)
	})
	t.Run("custom_ratio_limit", func(t *testing.T) {
		parent := t.TempDir()
		body := bytes.Repeat([]byte("A"), 1024)
		data := buildZip(t, zipEntry{name: "theme/repeat.css", body: body})
		// 极低的自定义阈值必须生效；提高阈值后同样数据可正常解压。
		expectExtractFail(t, parent, data, Options{AllowedExt: allowExts("css"), MaxCompressionRatio: 2}, ErrCompressionRatio)
		tmp, err := ExtractToTemp(data, parent, Options{AllowedExt: allowExts("css"), MaxCompressionRatio: 1e9})
		if err != nil {
			t.Fatalf("raised MaxCompressionRatio should allow entry: %v", err)
		}
		// zip 内唯一的顶层目录 theme 已被自动扁平化，文件落在临时目录根下。
		got, err := os.ReadFile(filepath.Join(tmp, "repeat.css"))
		if err != nil || len(got) != 1024 {
			t.Fatalf("extracted high-ratio entry incorrectly: len=%d err=%v", len(got), err)
		}
		if err := RemoveDir(tmp); err != nil {
			t.Fatalf("RemoveDir: %v", err)
		}
		assertParentEmpty(t, parent)
	})
	t.Run("too_many_entries_option", func(t *testing.T) {
		parent := t.TempDir()
		data := buildZip(t,
			zipEntry{name: "a.css", body: []byte("a")},
			zipEntry{name: "b.css", body: []byte("b")},
			zipEntry{name: "c.css", body: []byte("c")},
			zipEntry{name: "d.css", body: []byte("d")},
		)
		expectExtractFail(t, parent, data, Options{AllowedExt: allowExts("css"), MaxEntries: 3}, ErrTooManyEntries)
	})
	t.Run("default_max_entries", func(t *testing.T) {
		parent := t.TempDir()
		entries := make([]zipEntry, 0, DefaultMaxEntries+1)
		for i := 0; i < DefaultMaxEntries+1; i++ {
			entries = append(entries, zipEntry{name: "theme/f" + itoa(i) + ".css", body: []byte("x"), store: true})
		}
		data := buildZip(t, entries...)
		expectExtractFail(t, parent, data, Options{AllowedExt: allowExts("css")}, ErrTooManyEntries)
	})
	t.Run("archive_too_large", func(t *testing.T) {
		parent := t.TempDir()
		data := buildZip(t, zipEntry{name: "style.css", body: []byte("x")})
		expectExtractFail(t, parent, data, Options{AllowedExt: allowExts("css"), MaxCompressedBytes: int64(len(data)) - 1}, ErrArchiveTooLarge)
	})
	t.Run("invalid_archive", func(t *testing.T) {
		parent := t.TempDir()
		expectExtractFail(t, parent, []byte("this is not a zip archive"), Options{AllowedExt: allowExts("css")}, ErrInvalidArchive)
		expectExtractFail(t, parent, nil, Options{AllowedExt: allowExts("css")}, ErrInvalidArchive)
	})
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits [20]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[i:])
}

func TestExtractToTempExtensionWhitelistAndRequiredFiles(t *testing.T) {
	t.Run("denied_extension", func(t *testing.T) {
		parent := t.TempDir()
		data := buildZip(t, zipEntry{name: "theme/shell.php", body: []byte("<?php echo 1;")})
		expectExtractFail(t, parent, data, Options{AllowedExt: allowExts("css", "js", "json")}, ErrExtensionDenied)
	})
	t.Run("nil_whitelist_denies_all_files", func(t *testing.T) {
		parent := t.TempDir()
		data := buildZip(t, zipEntry{name: "theme/style.css", body: []byte("a{}")})
		expectExtractFail(t, parent, data, Options{}, ErrExtensionDenied)
	})
	t.Run("false_whitelist_entry_denies", func(t *testing.T) {
		parent := t.TempDir()
		data := buildZip(t, zipEntry{name: "theme/style.css", body: []byte("a{}")})
		expectExtractFail(t, parent, data, Options{AllowedExt: map[string]bool{".css": false}}, ErrExtensionDenied)
	})
	t.Run("no_extension_denied", func(t *testing.T) {
		parent := t.TempDir()
		data := buildZip(t, zipEntry{name: "theme/README", body: []byte("hi")})
		expectExtractFail(t, parent, data, Options{AllowedExt: allowExts("css", "md")}, ErrExtensionDenied)
	})
	t.Run("missing_required_after_flatten", func(t *testing.T) {
		parent := t.TempDir()
		data := buildZip(t,
			zipEntry{name: "theme/assets/app.css", body: []byte("a{}")},
			zipEntry{name: "theme/README.md", body: []byte("# theme")},
		)
		opts := Options{AllowedExt: allowExts("css", "md"), RequireFile: "style.css"}
		expectExtractFail(t, parent, data, opts, ErrMissingRequiredFile)
		// 扁平化后包装目录已被移除，不能再用扁平化前的路径作为必需文件。
		opts = Options{AllowedExt: allowExts("css", "md"), RequireFile: "theme/README.md"}
		expectExtractFail(t, parent, data, opts, ErrMissingRequiredFile)
	})
	t.Run("required_file_is_directory", func(t *testing.T) {
		parent := t.TempDir()
		data := buildZip(t, zipEntry{name: "assets/app.css", body: []byte("a{}")})
		opts := Options{AllowedExt: allowExts("css"), RequireFile: "assets"}
		expectExtractFail(t, parent, data, opts, ErrMissingRequiredFile)
	})
	t.Run("invalid_required_file_option", func(t *testing.T) {
		parent := t.TempDir()
		data := buildZip(t, zipEntry{name: "style.css", body: []byte("a{}")})
		for _, req := range []string{"../style.css", "/etc/passwd", ".env", "a//b.css"} {
			opts := Options{AllowedExt: allowExts("css"), RequireFile: req}
			expectExtractFail(t, parent, data, opts, ErrInvalidOption)
		}
	})
	t.Run("required_files_list_and_empty_archive", func(t *testing.T) {
		parent := t.TempDir()
		data := buildZip(t,
			zipEntry{name: "style.css", body: []byte("a{}")},
			zipEntry{name: "plugin.json", body: []byte("{}")},
		)
		tmp, err := ExtractToTemp(data, parent, Options{
			AllowedExt:   allowExts("css", "json"),
			RequireFiles: []string{"style.css", "plugin.json", "style.css"},
		})
		if err != nil {
			t.Fatalf("ExtractToTemp with RequireFiles: %v", err)
		}
		if err := RemoveDir(tmp); err != nil {
			t.Fatalf("RemoveDir: %v", err)
		}
		// 合法但为空的 zip：无必需文件时得到空临时目录；声明必需文件时必须失败并清理。
		empty := buildZip(t)
		tmpEmpty, err := ExtractToTemp(empty, parent, Options{AllowedExt: allowExts("css")})
		if err != nil {
			t.Fatalf("ExtractToTemp empty zip: %v", err)
		}
		if err := RemoveDir(tmpEmpty); err != nil {
			t.Fatalf("RemoveDir empty: %v", err)
		}
		expectExtractFail(t, parent, empty, Options{AllowedExt: allowExts("css"), RequireFile: "style.css"}, ErrMissingRequiredFile)
	})
}

func TestExtractToTempDuplicateAndConflictPaths(t *testing.T) {
	cases := []struct {
		name    string
		entries []zipEntry
		want    error
	}{
		{
			"exact_duplicate_file",
			[]zipEntry{
				{name: "theme/a.css", body: []byte("first")},
				{name: "theme/a.css", body: []byte("second")},
			},
			ErrDuplicateEntry,
		},
		{
			"case_insensitive_duplicate_file",
			[]zipEntry{
				{name: "theme/a.css", body: []byte("first")},
				{name: "theme/A.CSS", body: []byte("second")},
			},
			ErrDuplicateEntry,
		},
		{
			"duplicate_directory_entry",
			[]zipEntry{
				{name: "theme/assets/", mode: fs.ModeDir | 0o755},
				{name: "theme/assets/", mode: fs.ModeDir | 0o755},
				{name: "theme/assets/a.css", body: []byte("x")},
			},
			ErrDuplicateEntry,
		},
		{
			"file_then_nested_path_under_file",
			[]zipEntry{
				{name: "theme/a.json", body: []byte("{}")},
				{name: "theme/a.json/b.css", body: []byte("x")},
			},
			ErrPathConflict,
		},
		{
			"implicit_dir_then_same_name_file",
			[]zipEntry{
				{name: "theme/assets/a.css", body: []byte("x")},
				{name: "theme/assets", body: []byte("y")},
			},
			ErrPathConflict,
		},
		{
			"case_insensitive_parent_file_conflict",
			[]zipEntry{
				{name: "theme/Assets.css", body: []byte("x")},
				{name: "theme/assets.CSS/b.js", body: []byte("y")},
			},
			ErrPathConflict,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			data := buildZip(t, tc.entries...)
			expectExtractFail(t, parent, data, Options{AllowedExt: allowExts("css", "json")}, tc.want)
		})
	}
}

func TestExtractFailureCleansTempDirectory(t *testing.T) {
	parent := t.TempDir()
	// 第一个条目合法且已写入临时目录，第二个条目非法：整个临时目录必须被移除。
	data := buildZip(t,
		zipEntry{name: "theme/style.css", body: []byte("a{}")},
		zipEntry{name: "theme/assets/app.js", body: []byte("b()")},
		zipEntry{name: "theme/.git/config.json", body: []byte("{}")},
	)
	expectExtractFail(t, parent, data, Options{AllowedExt: allowExts("css", "js", "json")}, ErrIllegalPath)
	// 缺少必需文件同样应清理已完成解压的临时目录。
	valid := buildZip(t,
		zipEntry{name: "theme/style.css", body: []byte("a{}")},
		zipEntry{name: "theme/assets/app.js", body: []byte("b()")},
	)
	expectExtractFail(t, parent, valid, Options{AllowedExt: allowExts("css", "js"), RequireFile: "missing.css"}, ErrMissingRequiredFile)
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir for %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func TestSwapInDestAbsentAndReplaceExisting(t *testing.T) {
	parent := t.TempDir()
	tmp := filepath.Join(parent, ".tmp-aaa")
	dest := filepath.Join(parent, "theme")
	writeTree(t, tmp, map[string]string{"style.css": "body{color:red}", "assets/a.js": "console.log(1)"})
	if err := SwapIn(tmp, dest); err != nil {
		t.Fatalf("SwapIn into absent dest: %v", err)
	}
	if _, err := os.Lstat(tmp); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("tmp should have been moved, stat err=%v", err)
	}
	assertEntries(t, parent, "theme")
	if got := readFileString(t, filepath.Join(dest, "style.css")); got != "body{color:red}" {
		t.Errorf("dest content = %q", got)
	}
	if got := readFileString(t, filepath.Join(dest, "assets", "a.js")); got != "console.log(1)" {
		t.Errorf("dest nested content = %q", got)
	}

	// 覆盖更新：旧目录独有的文件消失，新内容就位，备份与临时目录均不残留。
	tmp2 := filepath.Join(parent, ".tmp-bbb")
	writeTree(t, tmp2, map[string]string{"style.css": "body{color:blue}", "version.txt": "2"})
	if err := SwapIn(tmp2, dest); err != nil {
		t.Fatalf("SwapIn replace existing: %v", err)
	}
	assertEntries(t, parent, "theme")
	assertEntries(t, dest, "style.css", "version.txt")
	if got := readFileString(t, filepath.Join(dest, "style.css")); got != "body{color:blue}" {
		t.Errorf("updated content = %q", got)
	}
	if _, err := os.Lstat(filepath.Join(dest, "assets")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("stale file/directory from previous version still present, err=%v", err)
	}
}

func TestSwapInRollbackAndFailurePaths(t *testing.T) {
	origRename := renamePath
	t.Cleanup(func() { renamePath = origRename })

	setup := func(t *testing.T) (parent, tmp, dest, absTmp, absDest string) {
		t.Helper()
		parent = t.TempDir()
		tmp = filepath.Join(parent, ".tmp-new")
		dest = filepath.Join(parent, "plugin")
		writeTree(t, tmp, map[string]string{"new.txt": "new"})
		writeTree(t, dest, map[string]string{"old.txt": "old"})
		absTmp, err := filepath.Abs(tmp)
		if err != nil {
			t.Fatalf("abs tmp: %v", err)
		}
		absDest, err = filepath.Abs(dest)
		if err != nil {
			t.Fatalf("abs dest: %v", err)
		}
		return parent, tmp, dest, absTmp, absDest
	}

	t.Run("swap_failure_rolls_back", func(t *testing.T) {
		parent, tmp, dest, absTmp, absDest := setup(t)
		injected := errors.New("injected swap rename failure")
		renamePath = func(oldpath, newpath string) error {
			if oldpath == absTmp && newpath == absDest {
				return injected
			}
			return origRename(oldpath, newpath)
		}
		err := SwapIn(tmp, dest)
		if !errors.Is(err, ErrSwapFailed) || !errors.Is(err, injected) {
			t.Fatalf("SwapIn error = %v, want ErrSwapFailed wrapping injected failure", err)
		}
		// 回滚成功：旧目录完整恢复，新临时目录被清理，备份目录不残留。
		assertEntries(t, parent, "plugin")
		assertEntries(t, dest, "old.txt")
		if got := readFileString(t, filepath.Join(dest, "old.txt")); got != "old" {
			t.Errorf("rolled back content = %q", got)
		}
		if _, err := os.Lstat(tmp); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("tmp should be removed after failed swap, stat err=%v", err)
		}
		for _, e := range mustReadDir(t, parent) {
			if strings.HasPrefix(e.Name(), ".bak-") || strings.HasPrefix(e.Name(), ".tmp-") {
				t.Errorf("leftover %s after rollback", e.Name())
			}
		}
	})

	t.Run("backup_failure_aborts_without_touching_dest", func(t *testing.T) {
		parent, tmp, dest, _, absDest := setup(t)
		injected := errors.New("injected backup rename failure")
		renamePath = func(oldpath, newpath string) error {
			if oldpath == absDest && strings.HasPrefix(filepath.Base(newpath), ".bak-") {
				return injected
			}
			return origRename(oldpath, newpath)
		}
		err := SwapIn(tmp, dest)
		if !errors.Is(err, ErrBackupFailed) || !errors.Is(err, injected) {
			t.Fatalf("SwapIn error = %v, want ErrBackupFailed wrapping injected failure", err)
		}
		assertEntries(t, parent, "plugin")
		assertEntries(t, dest, "old.txt")
		if _, err := os.Lstat(tmp); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("tmp should be removed after backup failure, stat err=%v", err)
		}
	})

	t.Run("rollback_failure_keeps_backup", func(t *testing.T) {
		parent, tmp, dest, absTmp, absDest := setup(t)
		injectedSwap := errors.New("injected swap failure")
		injectedRollback := errors.New("injected rollback failure")
		renamePath = func(oldpath, newpath string) error {
			if oldpath == absTmp && newpath == absDest {
				return injectedSwap
			}
			if newpath == absDest && strings.HasPrefix(filepath.Base(oldpath), ".bak-") {
				return injectedRollback
			}
			return origRename(oldpath, newpath)
		}
		err := SwapIn(tmp, dest)
		if !errors.Is(err, ErrSwapFailed) || !errors.Is(err, ErrBackupFailed) ||
			!errors.Is(err, injectedSwap) || !errors.Is(err, injectedRollback) {
			t.Fatalf("SwapIn error = %v, want joined swap+rollback failures", err)
		}
		// 回滚失败绝不能删除旧副本：dest 缺失、tmp 被清理、恰好保留一个 .bak-* 目录承载旧内容。
		if _, err := os.Lstat(dest); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("dest should not exist after failed rollback, stat err=%v", err)
		}
		if _, err := os.Lstat(tmp); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("tmp should be removed even when rollback fails, stat err=%v", err)
		}
		entries := mustReadDir(t, parent)
		if len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), ".bak-") {
			names := make([]string, 0, len(entries))
			for _, e := range entries {
				names = append(names, e.Name())
			}
			t.Fatalf("expected exactly one retained .bak-* directory, got %v", names)
		}
		backup := filepath.Join(parent, entries[0].Name())
		if got := readFileString(t, filepath.Join(backup, "old.txt")); got != "old" {
			t.Errorf("backup content = %q, want old", got)
		}
	})
}

func TestSwapInRejectsNonDirectoryAndBadPaths(t *testing.T) {
	parent := t.TempDir()
	tmp := filepath.Join(parent, ".tmp-new")
	writeTree(t, tmp, map[string]string{"new.txt": "new"})
	destFile := filepath.Join(parent, "existing-file")
	if err := os.WriteFile(destFile, []byte("keep"), 0o644); err != nil {
		t.Fatalf("write dest file: %v", err)
	}
	if err := SwapIn(tmp, destFile); !errors.Is(err, ErrDestCreateFailed) {
		t.Errorf("SwapIn onto regular file: err=%v, want ErrDestCreateFailed", err)
	}
	if got := readFileString(t, destFile); got != "keep" {
		t.Errorf("existing regular file modified: %q", got)
	}
	if _, err := os.Lstat(tmp); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("tmp not cleaned after refusing non-dir dest: %v", err)
	}
	assertEntries(t, parent, "existing-file")

	// 父目录不存在：中止并清理 tmp。
	tmp2 := filepath.Join(parent, "tmp-missing-parent")
	writeTree(t, tmp2, map[string]string{"new.txt": "new"})
	if err := SwapIn(tmp2, filepath.Join(parent, "no-such-parent", "plugin")); !errors.Is(err, ErrDestCreateFailed) {
		t.Errorf("SwapIn under missing parent: err=%v, want ErrDestCreateFailed", err)
	}
	if _, err := os.Lstat(tmp2); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("tmp not cleaned after missing parent failure: %v", err)
	}

	// 源不存在/不是目录。
	if err := SwapIn(filepath.Join(parent, "nope"), filepath.Join(parent, "dest")); !errors.Is(err, ErrSwapFailed) {
		t.Errorf("SwapIn with missing source: err=%v, want ErrSwapFailed", err)
	}
	// 文件系统根与空路径一律拒绝。
	root := filepath.VolumeName(parent) + string(os.PathSeparator)
	tmp3 := filepath.Join(parent, "tmp-root-guard")
	writeTree(t, tmp3, map[string]string{"a.txt": "a"})
	if err := SwapIn(tmp3, root); !errors.Is(err, ErrInvalidPath) {
		t.Errorf("SwapIn onto filesystem root %q: err=%v, want ErrInvalidPath", root, err)
	}
	if _, err := os.Stat(tmp3); err != nil {
		t.Errorf("root guard should not touch tmp: %v", err)
	}
	if err := SwapIn(tmp3, tmp3); !errors.Is(err, ErrInvalidPath) {
		t.Errorf("SwapIn with identical source/destination: err=%v, want ErrInvalidPath", err)
	}
	if got := readFileString(t, filepath.Join(tmp3, "a.txt")); got != "a" {
		t.Errorf("same-path guard must leave directory untouched, got %q", got)
	}
	if err := SwapIn("", "dest"); !errors.Is(err, ErrInvalidPath) {
		t.Errorf("SwapIn empty tmp: err=%v, want ErrInvalidPath", err)
	}
}

func mustReadDir(t *testing.T, dir string) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	return entries
}

func TestExtractThenSwapInIntegration(t *testing.T) {
	parent := t.TempDir()
	dest := filepath.Join(parent, "hello-theme")
	allowed := Options{AllowedExt: allowExts("css", "json"), RequireFile: "style.css"}

	v1 := buildZip(t,
		zipEntry{name: "hello-theme/style.css", body: []byte("v1")},
		zipEntry{name: "hello-theme/langs/zh.json", body: []byte(`{"v":1}`)},
		zipEntry{name: "hello-theme/old-only.js", body: []byte("old()")},
	)
	allowed.AllowedExt["js"] = true
	tmp1, err := ExtractToTemp(v1, parent, allowed)
	if err != nil {
		t.Fatalf("extract v1: %v", err)
	}
	if err := SwapIn(tmp1, dest); err != nil {
		t.Fatalf("swap v1: %v", err)
	}
	assertEntries(t, parent, "hello-theme")
	if got := readFileString(t, filepath.Join(dest, "style.css")); got != "v1" {
		t.Fatalf("v1 style.css = %q", got)
	}

	v2 := buildZip(t,
		zipEntry{name: "hello-theme/style.css", body: []byte("v2"), store: true},
		zipEntry{name: "hello-theme/langs/zh.json", body: []byte(`{"v":2}`)},
	)
	tmp2, err := ExtractToTemp(v2, parent, allowed)
	if err != nil {
		t.Fatalf("extract v2: %v", err)
	}
	if err := SwapIn(tmp2, dest); err != nil {
		t.Fatalf("swap v2: %v", err)
	}
	assertEntries(t, parent, "hello-theme")
	assertEntries(t, dest, "langs", "style.css")
	if got := readFileString(t, filepath.Join(dest, "style.css")); got != "v2" {
		t.Errorf("v2 style.css = %q", got)
	}
	if got := readFileString(t, filepath.Join(dest, "langs", "zh.json")); got != `{"v":2}` {
		t.Errorf("v2 langs content = %q", got)
	}
}

func TestRemoveDir(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "to-remove")
	writeTree(t, target, map[string]string{"a.txt": "a", "nested/b.txt": "b"})
	if err := RemoveDir(target); err != nil {
		t.Fatalf("RemoveDir: %v", err)
	}
	if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("target still exists, stat err=%v", err)
	}
	// 不存在视为成功（幂等清理）。
	if err := RemoveDir(target); err != nil {
		t.Errorf("RemoveDir nonexistent: %v", err)
	}
	fsRoot := filepath.VolumeName(root) + string(os.PathSeparator)
	for _, bad := range []string{"", "   ", ".", "..", "./", fsRoot} {
		if err := RemoveDir(bad); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("RemoveDir(%q): err=%v, want ErrInvalidPath", bad, err)
		}
	}
}
