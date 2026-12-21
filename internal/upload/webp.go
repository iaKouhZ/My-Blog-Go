package upload

import (
	"encoding/binary"
	"fmt"
)

// parseWebP 在只依赖标准库的前提下，对 WebP(RIFF/WEBP) 容器与帧头做尽可能完整的
// 结构校验。由于 golang.org/x/image/webp 不在项目依赖白名单内，本函数不进行像素级
// 解码，但会严格验证：RIFF 总长与分块边界/填充字节、VP8X 保留位与标志一致性、
// VP8 关键帧标记/起始码/分区长度/宽高、VP8L 签名/版本/宽高/透明位、
// ALPH 头与原始透明度长度、ANIM/ANMF 帧矩形与画布关系，以及子块顺序与重复。
// 任何未知块、截断块、尾随数据或标志与内容不一致都会被拒绝。
func parseWebP(data []byte) (int, int, error) {
	if len(data) < 12 || string(data[:4]) != "RIFF" || string(data[8:12]) != "WEBP" {
		return 0, 0, badWebP("missing RIFF/WEBP header")
	}
	riffSize := binary.LittleEndian.Uint32(data[4:8])
	// RIFF 声明的文件大小必须与实际字节数严格一致，尾随 HTML/脚本会在此被拒绝。
	if uint64(riffSize) != uint64(len(data)-8) {
		return 0, 0, badWebP("RIFF size %d does not match actual %d", riffSize, len(data)-8)
	}
	end := len(data)
	firstCC, firstPayload, next, err := readWebPChunk(data, 12, end)
	if err != nil {
		return 0, 0, badWebP("first chunk: %v", err)
	}
	switch firstCC {
	case "VP8 ":
		if next != end {
			return 0, 0, badWebP("simple lossy format must contain exactly one chunk")
		}
		return parseVP8Frame(firstPayload)
	case "VP8L":
		if next != end {
			return 0, 0, badWebP("simple lossless format must contain exactly one chunk")
		}
		w, h, _, err := parseVP8L(firstPayload)
		if err != nil {
			return 0, 0, err
		}
		return w, h, nil
	case "VP8X":
		return parseExtendedWebP(data, firstPayload, next, end)
	default:
		return 0, 0, badWebP("unexpected first chunk %q", firstCC)
	}
}

func badWebP(format string, args ...any) error {
	return fmt.Errorf("%w: webp: %s", ErrInvalidImage, fmt.Sprintf(format, args...))
}

// readWebPChunk 读取 [off,end) 内的一个 RIFF 块并返回其载荷与下一块偏移。
// 块大小为 uint32 且不含头与填充；奇数大小后必须有一个值为 0 的填充字节。
func readWebPChunk(data []byte, off, end int) (fourCC string, payload []byte, next int, err error) {
	if off < 0 || end > len(data) || off+8 > end {
		return "", nil, 0, fmt.Errorf("chunk header truncated at offset %d", off)
	}
	fourCC = string(data[off : off+4])
	size := binary.LittleEndian.Uint32(data[off+4 : off+8])
	payloadStart := off + 8
	remaining := end - payloadStart
	if uint64(size) > uint64(remaining) {
		return "", nil, 0, fmt.Errorf("chunk %q size %d exceeds remaining %d bytes", fourCC, size, remaining)
	}
	payloadEnd := payloadStart + int(size)
	next = payloadEnd
	if size&1 == 1 {
		if next >= end {
			return "", nil, 0, fmt.Errorf("chunk %q missing padding byte", fourCC)
		}
		if data[next] != 0 {
			return "", nil, 0, fmt.Errorf("chunk %q has non-zero padding byte", fourCC)
		}
		next++
	}
	return fourCC, data[payloadStart:payloadEnd], next, nil
}

// parseVP8Frame 校验 VP8 关键帧的 10 字节未压缩帧头并返回帧宽高。
// 参考 RFC 6386 §9.1 与 RFC 9649 §2.5。
func parseVP8Frame(payload []byte) (int, int, error) {
	if len(payload) < 10 {
		return 0, 0, badWebP("VP8 frame header truncated")
	}
	tag := uint32(payload[0]) | uint32(payload[1])<<8 | uint32(payload[2])<<16
	if tag&1 != 0 {
		return 0, 0, badWebP("VP8 frame is not a key frame")
	}
	version := (tag >> 1) & 0x07
	if version > 3 {
		return 0, 0, badWebP("VP8 version %d is reserved", version)
	}
	if (tag>>4)&1 == 0 {
		return 0, 0, badWebP("VP8 show_frame bit is not set")
	}
	firstPartition := int(tag >> 5)
	if payload[3] != 0x9d || payload[4] != 0x01 || payload[5] != 0x2a {
		return 0, 0, badWebP("VP8 start code missing")
	}
	// 未压缩帧头之后是第一分区；再之后至少还要有 1 字节令牌分区数据。
	if firstPartition == 0 || len(payload) <= 10+firstPartition {
		return 0, 0, badWebP("VP8 first partition truncated")
	}
	width := int(binary.LittleEndian.Uint16(payload[6:8]) & 0x3FFF)
	height := int(binary.LittleEndian.Uint16(payload[8:10]) & 0x3FFF)
	if width == 0 || height == 0 {
		return 0, 0, badWebP("VP8 frame dimensions are zero")
	}
	if err := checkDimensions(width, height); err != nil {
		return 0, 0, err
	}
	return width, height, nil
}

// parseVP8L 校验 VP8L 无损位流的 5 字节图像头（RFC 9649 §3.8.1）：
// 签名字节 0x2f，随后 14 位宽-1、14 位高-1、1 位 alpha_is_used、3 位版本（必须为 0）。
func parseVP8L(payload []byte) (int, int, bool, error) {
	if len(payload) < 6 || payload[0] != 0x2f {
		return 0, 0, false, badWebP("VP8L signature or image stream missing")
	}
	bits := binary.LittleEndian.Uint32(payload[1:5])
	if bits>>29 != 0 {
		return 0, 0, false, badWebP("VP8L version bits are non-zero")
	}
	width := int(bits&0x3FFF) + 1
	height := int((bits>>14)&0x3FFF) + 1
	alpha := (bits>>28)&1 == 1
	if err := checkDimensions(width, height); err != nil {
		return 0, 0, false, err
	}
	return width, height, alpha, nil
}

type webpFlags struct {
	icc   bool
	alpha bool
	exif  bool
	xmp   bool
	anim  bool
}

// parseExtendedWebP 解析 VP8X 扩展格式（RFC 9649 §2.7）。
func parseExtendedWebP(data, first []byte, off, end int) (int, int, error) {
	if len(first) != 10 {
		return 0, 0, badWebP("VP8X payload must be 10 bytes")
	}
	flagsByte := first[0]
	// 最高 2 位 Rsv、最低 1 位 R 以及 24 位 Reserved 必须为 0。
	if flagsByte&0xC1 != 0 || first[1] != 0 || first[2] != 0 || first[3] != 0 {
		return 0, 0, badWebP("VP8X reserved bits are non-zero")
	}
	flags := webpFlags{
		icc:   flagsByte&0x20 != 0,
		alpha: flagsByte&0x10 != 0,
		exif:  flagsByte&0x08 != 0,
		xmp:   flagsByte&0x04 != 0,
		anim:  flagsByte&0x02 != 0,
	}
	canvasW := int(uint32(first[4])|uint32(first[5])<<8|uint32(first[6])<<16) + 1
	canvasH := int(uint32(first[7])|uint32(first[8])<<8|uint32(first[9])<<16) + 1
	if err := checkDimensions(canvasW, canvasH); err != nil {
		return 0, 0, err
	}
	if flags.anim {
		return parseAnimatedWebP(data, off, end, flags, canvasW, canvasH)
	}
	return parseStillExtendedWebP(data, off, end, flags, canvasW, canvasH)
}

// parseStillExtendedWebP 处理非动画扩展格式：VP8X 之后仅允许单个位流分块
// （VP8 可前置一个 ALPH；VP8L 自带上限标志，不得与 ALPH 共存）、可选 ICCP（须在位流前）
// 与可选 EXIF/XMP 元数据。
func parseStillExtendedWebP(data []byte, off, end int, flags webpFlags, canvasW, canvasH int) (int, int, error) {
	seenICCP, seenEXIF, seenXMP := false, false, false
	imageSeen := false
	alphaSeen := false
	alphPending := false
	for off < end {
		fourCC, payload, next, err := readWebPChunk(data, off, end)
		if err != nil {
			return 0, 0, badWebP("chunk: %v", err)
		}
		off = next
		switch fourCC {
		case "ICCP":
			if !flags.icc {
				return 0, 0, badWebP("ICCP present without ICC flag")
			}
			if seenICCP {
				return 0, 0, badWebP("duplicate ICCP chunk")
			}
			if imageSeen || alphPending {
				return 0, 0, badWebP("ICCP must appear before image data")
			}
			seenICCP = true
		case "EXIF":
			if !flags.exif {
				return 0, 0, badWebP("EXIF present without Exif flag")
			}
			if seenEXIF {
				return 0, 0, badWebP("duplicate EXIF chunk")
			}
			seenEXIF = true
		case "XMP ":
			if !flags.xmp {
				return 0, 0, badWebP("XMP present without XMP flag")
			}
			if seenXMP {
				return 0, 0, badWebP("duplicate XMP chunk")
			}
			seenXMP = true
		case "ALPH":
			if imageSeen || alphPending {
				return 0, 0, badWebP("ALPH out of order or duplicated")
			}
			if !flags.alpha {
				return 0, 0, badWebP("ALPH present without Alpha flag")
			}
			// 静态扩展格式中位流尺寸必须等于画布尺寸（下方 VP8 分支会核对）。
			if err := validateALPH(payload, canvasW, canvasH); err != nil {
				return 0, 0, err
			}
			alphPending = true
		case "VP8 ":
			if imageSeen {
				return 0, 0, badWebP("duplicate bitstream chunk")
			}
			// VP8 的透明度只能来自 ALPH；Alpha 标志必须与 ALPH 是否出现一致。
			if flags.alpha != alphPending {
				return 0, 0, badWebP("Alpha flag and ALPH presence disagree")
			}
			w, h, err := parseVP8Frame(payload)
			if err != nil {
				return 0, 0, err
			}
			if w != canvasW || h != canvasH {
				return 0, 0, badWebP("VP8 frame %dx%d differs from canvas %dx%d", w, h, canvasW, canvasH)
			}
			imageSeen = true
			alphaSeen = alphPending
		case "VP8L":
			if imageSeen {
				return 0, 0, badWebP("duplicate bitstream chunk")
			}
			if alphPending {
				return 0, 0, badWebP("VP8L must not be combined with ALPH")
			}
			w, h, alpha, err := parseVP8L(payload)
			if err != nil {
				return 0, 0, err
			}
			if w != canvasW || h != canvasH {
				return 0, 0, badWebP("VP8L image %dx%d differs from canvas %dx%d", w, h, canvasW, canvasH)
			}
			imageSeen = true
			alphaSeen = alpha
		case "VP8X":
			return 0, 0, badWebP("duplicate VP8X chunk")
		case "ANIM", "ANMF":
			return 0, 0, badWebP("animation chunk present without Animation flag")
		default:
			return 0, 0, badWebP("unknown or disallowed chunk %q", fourCC)
		}
	}
	if !imageSeen {
		return 0, 0, badWebP("missing bitstream chunk")
	}
	if flags.alpha != alphaSeen {
		return 0, 0, badWebP("Alpha flag disagrees with bitstream transparency")
	}
	if flags.icc != seenICCP || flags.exif != seenEXIF || flags.xmp != seenXMP {
		return 0, 0, badWebP("VP8X feature flags disagree with present chunks")
	}
	return canvasW, canvasH, nil
}

// parseAnimatedWebP 处理动画扩展格式：VP8X → 可选 ICCP → ANIM → 一个或多个 ANMF →
// 可选 EXIF/XMP；ALPH/VP8/VP8L 只能出现在 ANMF 帧数据内部。
func parseAnimatedWebP(data []byte, off, end int, flags webpFlags, canvasW, canvasH int) (int, int, error) {
	seenICCP, seenANIM, seenEXIF, seenXMP := false, false, false, false
	frames := 0
	alphaSeen := false
	for off < end {
		fourCC, payload, next, err := readWebPChunk(data, off, end)
		if err != nil {
			return 0, 0, badWebP("chunk: %v", err)
		}
		off = next
		switch fourCC {
		case "ICCP":
			if !flags.icc {
				return 0, 0, badWebP("ICCP present without ICC flag")
			}
			if seenICCP {
				return 0, 0, badWebP("duplicate ICCP chunk")
			}
			if seenANIM || frames > 0 {
				return 0, 0, badWebP("ICCP must appear before animation data")
			}
			seenICCP = true
		case "ANIM":
			if seenANIM || frames > 0 {
				return 0, 0, badWebP("ANIM out of order or duplicated")
			}
			if len(payload) != 6 {
				return 0, 0, badWebP("ANIM payload must be 6 bytes")
			}
			seenANIM = true
		case "ANMF":
			if !seenANIM {
				return 0, 0, badWebP("ANMF appears before ANIM")
			}
			frameAlpha, _, _, err := parseANMF(payload, canvasW, canvasH)
			if err != nil {
				return 0, 0, err
			}
			frames++
			if frameAlpha {
				alphaSeen = true
			}
		case "EXIF":
			if !flags.exif {
				return 0, 0, badWebP("EXIF present without Exif flag")
			}
			if seenEXIF {
				return 0, 0, badWebP("duplicate EXIF chunk")
			}
			seenEXIF = true
		case "XMP ":
			if !flags.xmp {
				return 0, 0, badWebP("XMP present without XMP flag")
			}
			if seenXMP {
				return 0, 0, badWebP("duplicate XMP chunk")
			}
			seenXMP = true
		case "VP8X", "ALPH", "VP8 ", "VP8L":
			return 0, 0, badWebP("top-level %q not allowed in animated format", fourCC)
		default:
			return 0, 0, badWebP("unknown or disallowed chunk %q", fourCC)
		}
	}
	if !seenANIM || frames == 0 {
		return 0, 0, badWebP("animated image requires ANIM and at least one ANMF")
	}
	if flags.alpha != alphaSeen {
		return 0, 0, badWebP("Alpha flag disagrees with frame transparency")
	}
	if flags.icc != seenICCP || flags.exif != seenEXIF || flags.xmp != seenXMP {
		return 0, 0, badWebP("VP8X feature flags disagree with present chunks")
	}
	return canvasW, canvasH, nil
}

// parseANMF 校验动画帧头（16 字节）与帧内子块。帧矩形以 2 倍坐标定位且必须位于画布内；
// 帧内顺序固定为可选 ALPH 后跟唯一一个 VP8/VP8L，位流宽高必须等于帧头宽高。
func parseANMF(payload []byte, canvasW, canvasH int) (alpha bool, width, height int, err error) {
	if len(payload) < 16 {
		return false, 0, 0, badWebP("ANMF header truncated")
	}
	u24 := func(b []byte) int {
		return int(uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16)
	}
	x := u24(payload[0:3]) * 2
	y := u24(payload[3:6]) * 2
	width = u24(payload[6:9]) + 1
	height = u24(payload[9:12]) + 1
	if payload[15]&0xFC != 0 {
		return false, 0, 0, badWebP("ANMF reserved flag bits are non-zero")
	}
	if int64(x)+int64(width) > int64(canvasW) || int64(y)+int64(height) > int64(canvasH) {
		return false, 0, 0, badWebP("ANMF frame rectangle exceeds canvas")
	}
	if err := checkDimensions(width, height); err != nil {
		return false, 0, 0, err
	}

	off := 16
	alphSeen := false
	streamSeen := false
	streamAlpha := false
	for off < len(payload) {
		fourCC, sub, next, err := readWebPChunk(payload, off, len(payload))
		if err != nil {
			return false, 0, 0, badWebP("ANMF sub-chunk: %v", err)
		}
		off = next
		switch fourCC {
		case "ALPH":
			if alphSeen || streamSeen {
				return false, 0, 0, badWebP("ANMF ALPH out of order or duplicated")
			}
			if err := validateALPH(sub, width, height); err != nil {
				return false, 0, 0, err
			}
			alphSeen = true
		case "VP8 ":
			if streamSeen {
				return false, 0, 0, badWebP("ANMF has duplicate bitstream")
			}
			w, h, err := parseVP8Frame(sub)
			if err != nil {
				return false, 0, 0, err
			}
			if w != width || h != height {
				return false, 0, 0, badWebP("ANMF VP8 frame %dx%d differs from frame header %dx%d", w, h, width, height)
			}
			streamSeen = true
			streamAlpha = alphSeen
		case "VP8L":
			if streamSeen || alphSeen {
				return false, 0, 0, badWebP("ANMF VP8L duplicated or combined with ALPH")
			}
			w, h, alphaBit, err := parseVP8L(sub)
			if err != nil {
				return false, 0, 0, err
			}
			if w != width || h != height {
				return false, 0, 0, badWebP("ANMF VP8L frame %dx%d differs from frame header %dx%d", w, h, width, height)
			}
			streamSeen = true
			streamAlpha = alphaBit
		default:
			return false, 0, 0, badWebP("ANMF contains disallowed chunk %q", fourCC)
		}
	}
	if !streamSeen {
		return false, 0, 0, badWebP("ANMF missing bitstream")
	}
	return streamAlpha, width, height, nil
}

// validateALPH 校验 ALPH 头：最高 2 位保留为 0；P 仅允许 0/1；F 允许 0..3；
// C 仅允许 0（原始像素，长度必须恰为 width*height）或 1（VP8L 压缩流）。
func validateALPH(payload []byte, width, height int) error {
	if len(payload) < 2 {
		return badWebP("ALPH payload truncated")
	}
	b := payload[0]
	if b&0xC0 != 0 {
		return badWebP("ALPH reserved bits are non-zero")
	}
	if (b>>4)&0x03 > 1 {
		return badWebP("ALPH preprocessing method is undefined")
	}
	stream := payload[1:]
	switch b & 0x03 {
	case 0:
		if int64(len(stream)) != int64(width)*int64(height) {
			return badWebP("ALPH raw data length %d differs from %dx%d", len(stream), width, height)
		}
	case 1:
		// 压缩透明度流是隐式尺寸的 VP8L 图像流；仅能做非空检查，无法在此完整解码。
		if len(stream) == 0 {
			return badWebP("ALPH compressed stream is empty")
		}
	default:
		return badWebP("ALPH compression method is invalid")
	}
	return nil
}
