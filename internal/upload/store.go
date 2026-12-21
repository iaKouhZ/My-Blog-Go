package upload

import (
	"crypto/md5" // #nosec G501 -- MD5 仅用于内容寻址文件命名与秒传去重，不作安全校验和
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// StoreImage 先执行 Validate，再把原始字节按内容哈希落盘到
// <dir>/YYYY/MM/<md5>.<ext>（dir 为 uploads 根目录，如 APP_ROOT/uploads）。
//
// 命名完全由内容与实际类型决定，API 不接收原始文件名，因此不存在用户可控的
// 路径片段。同一自然月内相同内容命中既有文件即跳过写入并标记 Stored.Deduped；
// 跨月上传会在新月份目录再落一份（与 PHP 版 date('Y/m') 的行为一致）。
//
// 落盘过程不覆盖既有内容：若目标路径已存在但不是普通文件或摘要不一致，返回
// ErrDestinationConflict。任意失败都会清理本次临时文件；成功后临时文件不会残留。
func StoreImage(dir string, data []byte, opts Options) (Stored, error) {
	img, err := Validate(data, opts)
	if err != nil {
		return Stored{}, err
	}
	if strings.TrimSpace(dir) == "" {
		return Stored{}, fmt.Errorf("%w: empty directory", ErrInvalidDir)
	}
	now := time.Now()
	if opts.Now != nil {
		now = opts.Now()
	}
	year := fmt.Sprintf("%04d", now.Year())
	month := fmt.Sprintf("%02d", int(now.Month()))
	subPath := year + "/" + month + "/" + img.Filename
	targetDir := filepath.Join(dir, year, month)
	if err := os.MkdirAll(targetDir, 0o750); err != nil {
		return Stored{}, fmt.Errorf("%w: create target directory: %w", ErrStoreFailed, err)
	}
	dest := filepath.Join(targetDir, img.Filename)
	deduped, err := publishImage(dest, data, img.MD5)
	if err != nil {
		return Stored{}, err
	}
	return Stored{
		Image:   img,
		SubPath: subPath,
		Path:    UploadsPrefix + "/" + subPath,
		Deduped: deduped,
	}, nil
}

// publishImage 以临时文件 + 原子发布完成落盘。
//
// os.CreateTemp 使用 O_EXCL 保证临时文件名唯一；发布阶段优先用 os.Link 做
// "不存在才创建"的原子发布，从而在并发同内容上传时只有一个请求是真正写盘者，
// 其余请求识别为秒传命中。文件系统不支持硬链接时退回 os.Rename（Windows 上
// 目标已存在会失败并被识别为命中；Unix 上同名目标内容必然相同，原子替换无害）。
func publishImage(dest string, data []byte, wantMD5 string) (bool, error) {
	// 目标路径由上传根目录与内容哈希文件名拼接而来；用 os.Root 固定目标目录，
	// 即使上层传入异常路径也无法逃逸出该目录。
	root, err := os.OpenRoot(filepath.Dir(dest))
	if err != nil {
		return false, fmt.Errorf("%w: open target directory: %w", ErrStoreFailed, err)
	}
	defer root.Close()
	name := filepath.Base(dest)
	ok, err := existingMatches(root, name, wantMD5)
	if err != nil {
		return false, err
	}
	if ok {
		return true, nil
	}

	tmp, err := writeTempFile(filepath.Dir(dest), data)
	if err != nil {
		return false, fmt.Errorf("%w: write temp file: %w", ErrStoreFailed, err)
	}
	if linkErr := os.Link(tmp, dest); linkErr == nil {
		if rmErr := os.Remove(tmp); rmErr != nil {
			return false, fmt.Errorf("%w: remove temp file after publish: %w", ErrStoreFailed, rmErr)
		}
		return false, nil
	}
	// 硬链接失败：多半是并发请求已发布同名文件；也可能是文件系统不支持硬链接。
	if ok, existErr := existingMatches(root, name, wantMD5); existErr != nil {
		return false, errors.Join(existErr, cleanupTemp(tmp))
	} else if ok {
		if rmErr := os.Remove(tmp); rmErr != nil {
			return true, fmt.Errorf("%w: remove temp file after dedupe: %w", ErrStoreFailed, rmErr)
		}
		return true, nil
	}
	if err := os.Rename(tmp, dest); err != nil {
		if ok, existErr := existingMatches(root, name, wantMD5); existErr == nil && ok {
			if rmErr := os.Remove(tmp); rmErr != nil {
				return true, fmt.Errorf("%w: remove temp file after dedupe: %w", ErrStoreFailed, rmErr)
			}
			return true, nil
		}
		return false, errors.Join(fmt.Errorf("%w: publish image: %w", ErrStoreFailed, err), cleanupTemp(tmp))
	}
	return false, nil
}

func cleanupTemp(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: cleanup temp file: %w", ErrStoreFailed, err)
	}
	return nil
}

// writeTempFile 在目标目录内创建 O_EXCL 临时文件，写入完整内容并设置 0644 后返回路径。
// 任何错误都会关闭并删除临时文件；临时文件以点开头，不会与内容寻址文件名冲突。
func writeTempFile(dir string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, ".upload-*.tmp")
	if err != nil {
		return "", err
	}
	name := f.Name()
	fail := func(cause error) (string, error) {
		closeErr := f.Close()
		rmErr := os.Remove(name)
		parts := []error{cause}
		if closeErr != nil {
			parts = append(parts, closeErr)
		}
		if rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
			parts = append(parts, rmErr)
		}
		return "", errors.Join(parts...)
	}
	if err := f.Chmod(0o644); err != nil {
		return fail(err)
	}
	n, err := f.Write(data)
	if err != nil {
		return fail(err)
	}
	if n != len(data) {
		return fail(io.ErrShortWrite)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		rmErr := os.Remove(name)
		if rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
			return "", errors.Join(err, rmErr)
		}
		return "", err
	}
	return name, nil
}

// existingMatches 区分三种情况：(true, nil) 目标已存在且摘要一致；
// (false, nil) 目标尚不存在；(false, error) 目标存在但不是普通文件、读取失败或摘要不一致。
// 后一种情况绝不能被当成秒传成功，也不会被覆盖。
func existingMatches(root *os.Root, name, wantMD5 string) (bool, error) {
	fi, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: inspect existing file: %w", ErrStoreFailed, err)
	}
	if !fi.Mode().IsRegular() {
		return false, fmt.Errorf("%w: existing path %q is not a regular file", ErrDestinationConflict, fi.Name())
	}
	f, err := root.Open(name)
	if err != nil {
		return false, fmt.Errorf("%w: open existing file: %w", ErrStoreFailed, err)
	}
	h := md5.New() // #nosec G401 -- 仅重算既有文件摘要以核对内容寻址文件名与秒传去重，不作安全校验和
	_, copyErr := io.Copy(h, f)
	closeErr := f.Close()
	if copyErr != nil {
		return false, errors.Join(fmt.Errorf("%w: hash existing file: %w", ErrStoreFailed, copyErr), closeErr)
	}
	if closeErr != nil {
		return false, fmt.Errorf("%w: close existing file: %w", ErrStoreFailed, closeErr)
	}
	if hex.EncodeToString(h.Sum(nil)) != wantMD5 {
		return false, fmt.Errorf("%w: %s", ErrDestinationConflict, fi.Name())
	}
	return true, nil
}
