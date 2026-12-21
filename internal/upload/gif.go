package upload

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// MaxGIFFrames 是允许进入完整解码的 GIF 帧数上限，防止海量微帧消耗 CPU。
	MaxGIFFrames = 2048
	// MaxGIFTotalPixels 是全部帧解码后像素总量（按帧矩形面积累加）的上限，
	// 用于约束 gif.DecodeAll 的峰值内存；逻辑屏幕本身仍受单边/总像素硬上限约束。
	MaxGIFTotalPixels int64 = 100_000_000
)

// scanGIF 线性扫描 GIF 的全部块结构（不分配任何像素缓冲），校验：
// 头与逻辑屏幕、全局/局部色表边界、每个图像帧矩形必须位于逻辑屏幕内、
// 每帧 LZW 最小码宽为 2..8、所有子块链在文件内完整终止、文件以尾标记 0x3B 结束
// 且尾标记后没有多余字节。同时累计帧数与各帧矩形像素总量供预算裁决。
func scanGIF(data []byte) (frames int, totalPixels int64, screenW, screenH int, err error) {
	if len(data) < 13 {
		return 0, 0, 0, 0, fmt.Errorf("%w: header truncated", ErrInvalidImage)
	}
	header := string(data[:6])
	if header != "GIF87a" && header != "GIF89a" {
		return 0, 0, 0, 0, fmt.Errorf("%w: bad gif signature", ErrInvalidImage)
	}
	screenW = int(binary.LittleEndian.Uint16(data[6:8]))
	screenH = int(binary.LittleEndian.Uint16(data[8:10]))
	packed := data[10]
	hasGlobalTable := packed&0x80 != 0
	pos := 13
	if hasGlobalTable {
		// 色表项数 = 2^(N+1)，每项 3 字节。
		tableSize := 3 << ((packed & 0x07) + 1)
		if pos+tableSize > len(data) {
			return 0, 0, 0, 0, fmt.Errorf("%w: global color table truncated", ErrInvalidImage)
		}
		pos += tableSize
	}

	fail := func(reason string) (int, int64, int, int, error) {
		return 0, 0, 0, 0, fmt.Errorf("%w: %s", ErrInvalidImage, reason)
	}
	skipSubBlocks := func() error {
		for {
			if pos >= len(data) {
				return errors.New("sub-block chain truncated")
			}
			n := int(data[pos])
			pos++
			if n == 0 {
				return nil
			}
			if pos+n > len(data) {
				return errors.New("sub-block payload truncated")
			}
			pos += n
		}
	}

	for {
		if pos >= len(data) {
			return fail("missing trailer")
		}
		switch data[pos] {
		case 0x3B: // Trailer
			pos++
			if pos != len(data) {
				return fail(fmt.Sprintf("%d trailing bytes after trailer", len(data)-pos))
			}
			if frames == 0 {
				return fail("missing image data")
			}
			return frames, totalPixels, screenW, screenH, nil

		case 0x21: // Extension
			if pos+2 > len(data) {
				return fail("extension truncated")
			}
			label := data[pos+1]
			// 与标准库解码器保持同一白名单：GCE/PlainText/Comment/Application。
			if label != 0xF9 && label != 0x01 && label != 0xFE && label != 0xFF {
				return fail(fmt.Sprintf("unsupported extension 0x%02X", label))
			}
			pos += 2
			if err := skipSubBlocks(); err != nil {
				return fail("extension: " + err.Error())
			}

		case 0x2C: // Image Descriptor
			if pos+10 > len(data) {
				return fail("image descriptor truncated")
			}
			left := int(binary.LittleEndian.Uint16(data[pos+1 : pos+3]))
			top := int(binary.LittleEndian.Uint16(data[pos+3 : pos+5]))
			width := int(binary.LittleEndian.Uint16(data[pos+5 : pos+7]))
			height := int(binary.LittleEndian.Uint16(data[pos+7 : pos+9]))
			fields := data[pos+9]
			pos += 10
			if width == 0 || height == 0 {
				return fail("zero-sized frame")
			}
			// GIF 规范要求每帧位于逻辑屏幕内；这也让解码分配受画布上限约束。
			if left+width > screenW || top+height > screenH {
				return fail("frame rectangle exceeds logical screen")
			}
			hasLocalTable := fields&0x80 != 0
			if hasLocalTable {
				tableSize := 3 << ((fields & 0x07) + 1)
				if pos+tableSize > len(data) {
					return fail("local color table truncated")
				}
				pos += tableSize
			} else if !hasGlobalTable {
				return fail("frame has no color table")
			}
			if pos >= len(data) {
				return fail("missing LZW code size")
			}
			litWidth := int(data[pos])
			pos++
			if litWidth < 2 || litWidth > 8 {
				return fail(fmt.Sprintf("invalid LZW minimum code size %d", litWidth))
			}
			if err := skipSubBlocks(); err != nil {
				return fail("image data: " + err.Error())
			}
			frames++
			totalPixels += int64(width) * int64(height)
			// 提前拒绝，避免继续扫描数百万微帧；具体错误在 decodeGIF 中统一包装。
			if frames > MaxGIFFrames || totalPixels > MaxGIFTotalPixels {
				return frames, totalPixels, screenW, screenH, fmt.Errorf("%w: gif frames=%d decoded-pixels=%d", ErrImageTooComplex, frames, totalPixels)
			}

		default:
			return fail(fmt.Sprintf("unknown block 0x%02X", data[pos]))
		}
	}
}
