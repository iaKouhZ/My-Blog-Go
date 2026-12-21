package upload

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// checkJPEGStructure 按 JPEG 标记段结构定位真正的 EOI，并要求它恰好落在文件末尾。
//
// 为什么不直接用解码后的 Reader 余量判断：标准库 jpeg 解码器内部带预读缓冲，
// 尾随的 HTML/脚本可能已被吞进缓冲区，无法从外部 Reader 观察；
// 而仅靠 jpeg.Decode 又会忽略 EOI 之后的任意字节。手工跳过标记段与熵编码数据，
// 既能准确找到 EOI，又不会把 EXIF 缩略图或熵数据里的 0xFFD9 误判为结尾。
func checkJPEGStructure(data []byte) error {
	if len(data) < 4 || data[0] != 0xFF || data[1] != 0xD8 {
		return errors.New("missing SOI marker")
	}
	pos := 2
	inScan := false
	for {
		var marker byte
		if inScan {
			// 熵编码段：FF00 是字节填充，FFD0..FFD7 是重启标记，连续的 FF 是填充；
			// 其余 FF xx 才是一个真正结束本扫描段的标记。
			for {
				if pos >= len(data) {
					return errors.New("truncated entropy-coded scan")
				}
				if data[pos] != 0xFF {
					pos++
					continue
				}
				j := pos + 1
				if j >= len(data) {
					return errors.New("truncated marker in scan")
				}
				b := data[j]
				switch {
				case b == 0x00:
					pos = j + 1
					continue
				case b == 0xFF:
					pos = j
					continue
				case b >= 0xD0 && b <= 0xD7:
					pos = j + 1
					continue
				}
				marker = b
				pos = j + 1
				inScan = false
				break
			}
		} else {
			if pos >= len(data) || data[pos] != 0xFF {
				return errors.New("expected marker prefix")
			}
			for pos < len(data) && data[pos] == 0xFF {
				pos++
			}
			if pos >= len(data) {
				return errors.New("truncated marker")
			}
			marker = data[pos]
			pos++
		}

		switch {
		case marker == 0xD9:
			if pos != len(data) {
				return fmt.Errorf("%d trailing bytes after EOI", len(data)-pos)
			}
			return nil
		case marker == 0x01:
			// TEM 是独立标记，没有长度字段。
			continue
		case marker == 0xD8 || marker == 0x00 || marker == 0xFF || (marker >= 0xD0 && marker <= 0xD7):
			return fmt.Errorf("unexpected marker 0xFF%02X", marker)
		}

		// 其余标记都带 2 字节大端长度（含长度字段自身），按长度跳过段内容。
		if pos+2 > len(data) {
			return errors.New("truncated segment length")
		}
		segLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
		if segLen < 2 || pos+segLen > len(data) {
			return errors.New("invalid segment length")
		}
		pos += segLen
		if marker == 0xDA {
			// SOS 头之后是熵编码数据，直到下一个非 RST/填充的标记。
			inScan = true
		}
	}
}
