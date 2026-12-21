package upload

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sync"
	"testing"
	"time"
)

func fixedNow(year int, month time.Month, day int) func() time.Time {
	return func() time.Time {
		return time.Date(year, month, day, 12, 30, 0, 0, time.Local)
	}
}

func TestStoreImagePathConventionAndDedupe(t *testing.T) {
	uploadsRoot := t.TempDir()
	pngData := makePNG(t, 20, 14)
	opts := Options{Now: fixedNow(2026, time.December, 17)}

	first, err := StoreImage(uploadsRoot, pngData, opts)
	if err != nil {
		t.Fatalf("first StoreImage: %v", err)
	}
	if first.MIME != "image/png" || first.Ext != "png" || first.Width != 20 || first.Height != 14 {
		t.Fatalf("unexpected metadata: %+v", first.Image)
	}
	if first.Filename != first.MD5+".png" {
		t.Fatalf("Filename = %q, want md5+.png", first.Filename)
	}
	wantSub := "2026/12/" + first.Filename
	wantPath := "uploads/" + wantSub
	if first.SubPath != wantSub || first.Path != wantPath {
		t.Fatalf("SubPath/Path = %q/%q, want %q/%q", first.SubPath, first.Path, wantSub, wantPath)
	}
	if first.Deduped {
		t.Fatalf("first store reported Deduped=true")
	}
	full := filepath.Join(uploadsRoot, "2026", "12", first.Filename)
	got, err := os.ReadFile(full)
	if err != nil {
		t.Fatalf("read stored file: %v", err)
	}
	if !bytes.Equal(got, pngData) {
		t.Fatalf("stored bytes differ from upload")
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(full); err != nil {
			t.Fatalf("stat stored file: %v", err)
		} else if fi.Mode().Perm() != 0o644 {
			t.Errorf("stored file mode = %o, want 644", fi.Mode().Perm())
		}
	}
	assertDirEntries(t, filepath.Join(uploadsRoot, "2026", "12"), []string{first.Filename})

	// 同月相同内容必须秒传命中，不再产生新文件/临时文件。
	second, err := StoreImage(uploadsRoot, pngData, opts)
	if err != nil {
		t.Fatalf("second StoreImage: %v", err)
	}
	if !second.Deduped || second.Path != first.Path || second.Filename != first.Filename {
		t.Fatalf("second store = %+v, want dedupe hit with same path", second)
	}
	assertDirEntries(t, filepath.Join(uploadsRoot, "2026", "12"), []string{first.Filename})

	// 跨月相同内容按 PHP date('Y/m') 语义落到新的月份目录，不跨目录去重。
	third, err := StoreImage(uploadsRoot, pngData, Options{Now: fixedNow(2027, time.January, 2)})
	if err != nil {
		t.Fatalf("third StoreImage: %v", err)
	}
	if third.Deduped {
		t.Fatalf("new month store reported Deduped=true")
	}
	if third.MD5 != first.MD5 || third.Path != "uploads/2027/01/"+first.Filename || third.SubPath != "2027/01/"+first.Filename {
		t.Fatalf("cross-month path = %q/%q, want 2027/01/%s", third.Path, third.SubPath, first.Filename)
	}
	if _, err := os.Stat(filepath.Join(uploadsRoot, "2027", "01", first.Filename)); err != nil {
		t.Fatalf("cross-month file missing: %v", err)
	}
	assertDirEntries(t, filepath.Join(uploadsRoot, "2027", "01"), []string{first.Filename})
}

func TestStoreImageCanonicalExtensionFromContent(t *testing.T) {
	cases := []struct {
		name    string
		data    []byte
		wantExt string
		wantMIM string
	}{
		{"png", makePNG(t, 12, 9), "png", "image/png"},
		{"jpeg", makeJPEG(t, 12, 9), "jpg", "image/jpeg"},
		{"gif", makeGIF(t, 12, 9, 2), "gif", "image/gif"},
		{"webp", mustBase64(t, fixtureWebPLossyRGB), "webp", "image/webp"},
	}
	opts := Options{Now: fixedNow(2026, time.December, 1)}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			stored, err := StoreImage(root, tc.data, opts)
			if err != nil {
				t.Fatalf("StoreImage: %v", err)
			}
			// API 不接收原始文件名；扩展名只能来自真实类型，尤其 JPEG 必须是 .jpg 而非 .jpeg。
			if stored.MIME != tc.wantMIM || stored.Ext != tc.wantExt {
				t.Errorf("MIME/Ext = %q/%q, want %q/%q", stored.MIME, stored.Ext, tc.wantMIM, tc.wantExt)
			}
			if stored.Filename != stored.MD5+"."+tc.wantExt {
				t.Errorf("Filename = %q, want %s.%s", stored.Filename, stored.MD5, tc.wantExt)
			}
			if stored.Path != "uploads/2026/12/"+stored.Filename {
				t.Errorf("Path = %q", stored.Path)
			}
			full := filepath.Join(root, "2026", "12", stored.Filename)
			got, err := os.ReadFile(full)
			if err != nil || !bytes.Equal(got, tc.data) {
				t.Errorf("stored content mismatch: err=%v", err)
			}
		})
	}
}

func TestStoreImageDefaultClock(t *testing.T) {
	root := t.TempDir()
	data := makePNG(t, 10, 10)
	stored, err := StoreImage(root, data, Options{})
	if err != nil {
		t.Fatalf("StoreImage with default clock: %v", err)
	}
	pattern := regexp.MustCompile(`^uploads/\d{4}/\d{2}/[0-9a-f]{32}\.png$`)
	if !pattern.MatchString(stored.Path) {
		t.Errorf("Path = %q, does not match uploads/YYYY/MM/<md5>.png", stored.Path)
	}
	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(stored.SubPath))); err != nil {
		t.Errorf("stored file missing: %v", err)
	}
}

func TestStoreImageConcurrentSameContent(t *testing.T) {
	root := t.TempDir()
	data := makePNG(t, 40, 30)
	opts := Options{Now: fixedNow(2026, time.December, 17)}
	const workers = 24
	type result struct {
		stored Stored
		err    error
	}
	start := make(chan struct{})
	results := make(chan result, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			stored, err := StoreImage(root, data, opts)
			results <- result{stored: stored, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	var first *Stored
	created := 0
	deduped := 0
	for r := range results {
		if r.err != nil {
			t.Fatalf("concurrent StoreImage failed: %v", r.err)
		}
		s := r.stored
		if first == nil {
			copied := s
			first = &copied
		} else if s.Path != first.Path || s.Filename != first.Filename || s.MD5 != first.MD5 {
			t.Errorf("inconsistent result paths: %q vs %q", s.Path, first.Path)
		}
		if s.Deduped {
			deduped++
		} else {
			created++
		}
	}
	if first == nil {
		t.Fatal("no concurrent results")
	}
	if created != 1 || deduped != workers-1 {
		t.Errorf("created=%d deduped=%d, want exactly one writer and %d dedupe hits", created, deduped, workers-1)
	}
	targetDir := filepath.Join(root, "2026", "12")
	assertDirEntries(t, targetDir, []string{first.Filename})
	got, err := os.ReadFile(filepath.Join(targetDir, first.Filename))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("concurrent stored content mismatch: err=%v", err)
	}
}

func TestStoreImageExistingConflictIsNotOverwritten(t *testing.T) {
	root := t.TempDir()
	data := makePNG(t, 10, 10)
	img, err := Validate(data, Options{})
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	targetDir := filepath.Join(root, "2026", "12")
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	dest := filepath.Join(targetDir, img.Filename)
	corrupt := []byte("pre-existing different content")
	if err := os.WriteFile(dest, corrupt, 0o644); err != nil {
		t.Fatalf("plant existing file: %v", err)
	}
	opts := Options{Now: fixedNow(2026, time.December, 17)}
	if _, err := StoreImage(root, data, opts); !errors.Is(err, ErrDestinationConflict) {
		t.Fatalf("StoreImage over conflicting existing file: err=%v, want ErrDestinationConflict", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, corrupt) {
		t.Fatalf("existing file was modified: err=%v content=%q", err, got)
	}
	assertDirEntries(t, targetDir, []string{img.Filename})

	// 若既有文件内容与摘要一致（例如上次并发/历史写入），应直接秒传命中。
	if err := os.WriteFile(dest, data, 0o644); err != nil {
		t.Fatalf("rewrite existing file: %v", err)
	}
	stored, err := StoreImage(root, data, opts)
	if err != nil {
		t.Fatalf("StoreImage over identical existing file: %v", err)
	}
	if !stored.Deduped {
		t.Errorf("expected Deduped=true for identical existing file")
	}
}

func TestStoreImageRejectsBeforeCreatingDirectories(t *testing.T) {
	root := t.TempDir()
	uploadsRoot := filepath.Join(root, "uploads")
	data := makePNG(t, 10, 10)
	// 非法内容与超限内容都必须在 Validate 阶段失败，不得创建 uploads/YYYY/MM 或临时文件。
	for _, tc := range []struct {
		name string
		data []byte
		opts Options
	}{
		{"unsupported_html", []byte("<html><script>alert(1)</script></html>"), Options{Now: fixedNow(2026, time.December, 17)}},
		{"empty", nil, Options{Now: fixedNow(2026, time.December, 17)}},
		{"too_large", data, Options{MaxBytes: int64(len(data)) - 1, Now: fixedNow(2026, time.December, 17)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := StoreImage(uploadsRoot, tc.data, tc.opts); err == nil {
				t.Fatalf("StoreImage accepted %s", tc.name)
			}
			if _, err := os.Stat(uploadsRoot); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("uploads root should not exist after rejected upload, stat err=%v", err)
			}
		})
	}
	if _, err := StoreImage("", data, Options{Now: fixedNow(2026, time.December, 17)}); !errors.Is(err, ErrInvalidDir) {
		t.Errorf("StoreImage with empty dir: err=%v, want ErrInvalidDir", err)
	}
	if _, err := StoreImage("   ", data, Options{Now: fixedNow(2026, time.December, 17)}); !errors.Is(err, ErrInvalidDir) {
		t.Errorf("StoreImage with blank dir: err=%v, want ErrInvalidDir", err)
	}
}

func assertDirEntries(t *testing.T, dir string, want []string) {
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
		t.Fatalf("directory %s entries = %v, want %v", dir, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			// 某些文件系统 ReadDir 顺序不保证；只按集合比较。
			found := false
			for _, g := range got {
				if g == want[i] {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("directory %s entries = %v, want %v", dir, got, want)
			}
		}
	}
	for _, name := range got {
		if regexp.MustCompile(`^\.upload-.*\.tmp$`).MatchString(name) {
			t.Fatalf("stray temp file left in %s: %s", dir, name)
		}
	}
}
