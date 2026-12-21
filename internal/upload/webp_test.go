package upload

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

const (
	wFlagICC   byte = 0x20
	wFlagAlpha byte = 0x10
	wFlagExif  byte = 0x08
	wFlagXMP   byte = 0x04
	wFlagAnim  byte = 0x02
)

func webpChunk(fourCC string, payload []byte) []byte {
	n := len(payload)
	out := make([]byte, 8+n+(n&1))
	copy(out[:4], fourCC)
	binary.LittleEndian.PutUint32(out[4:8], uint32(n))
	copy(out[8:], payload)
	return out
}

func webpRIFF(chunks ...[]byte) []byte {
	body := bytes.Join(chunks, nil)
	out := make([]byte, 12+len(body))
	copy(out[:4], "RIFF")
	binary.LittleEndian.PutUint32(out[4:8], uint32(4+len(body)))
	copy(out[8:12], "WEBP")
	copy(out[12:], body)
	return out
}

// craftVP8Payload 生成 10 字节未压缩帧头 + firstPartition(4) + 令牌分区占位字节，
// 不包含真实熵编码位流，仅用于验证容器/帧头解析与尺寸边界。
func craftVP8Payload(w, h int) []byte {
	const firstPartition = 4
	tag := uint32(1<<4) | uint32(firstPartition)<<5 // 关键帧(bit0=0)、version=0、show_frame=1
	payload := make([]byte, 10+firstPartition+4)
	payload[0] = byte(tag)
	payload[1] = byte(tag >> 8)
	payload[2] = byte(tag >> 16)
	payload[3], payload[4], payload[5] = 0x9d, 0x01, 0x2a
	binary.LittleEndian.PutUint16(payload[6:8], uint16(w&0x3FFF))
	binary.LittleEndian.PutUint16(payload[8:10], uint16(h&0x3FFF))
	for i := 10; i < len(payload); i++ {
		payload[i] = byte(i)
	}
	return payload
}

func craftVP8LPayload(w, h int, alpha bool) []byte {
	bits := uint32(w-1) | uint32(h-1)<<14
	if alpha {
		bits |= 1 << 28
	}
	payload := make([]byte, 12)
	payload[0] = 0x2f
	binary.LittleEndian.PutUint32(payload[1:5], bits)
	for i := 5; i < len(payload); i++ {
		payload[i] = byte(0xA0 + i)
	}
	return payload
}

func craftVP8XPayload(w, h int, flags byte) []byte {
	b := make([]byte, 10)
	b[0] = flags
	wm1, hm1 := uint32(w-1), uint32(h-1)
	b[4], b[5], b[6] = byte(wm1), byte(wm1>>8), byte(wm1>>16)
	b[7], b[8], b[9] = byte(hm1), byte(hm1>>8), byte(hm1>>16)
	return b
}

func vp8Chunk(w, h int) []byte { return webpChunk("VP8 ", craftVP8Payload(w, h)) }
func vp8lChunk(w, h int, alpha bool) []byte {
	return webpChunk("VP8L", craftVP8LPayload(w, h, alpha))
}
func vp8xChunk(w, h int, flags byte) []byte {
	return webpChunk("VP8X", craftVP8XPayload(w, h, flags))
}

func withVP8Tag(payload []byte, tag uint32) []byte {
	out := append([]byte(nil), payload...)
	out[0], out[1], out[2] = byte(tag), byte(tag>>8), byte(tag>>16)
	return out
}

func makeANMFPayload(xField, yField, widthMinus1, heightMinus1 int, flags byte, duration int, subchunks ...[]byte) []byte {
	hdr := make([]byte, 16)
	u24 := func(b []byte, v int) {
		b[0], b[1], b[2] = byte(v), byte(v>>8), byte(v>>16)
	}
	u24(hdr[0:3], xField)
	u24(hdr[3:6], yField)
	u24(hdr[6:9], widthMinus1)
	u24(hdr[9:12], heightMinus1)
	u24(hdr[12:15], duration)
	hdr[15] = flags
	return append(hdr, bytes.Join(subchunks, nil)...)
}

func anmfChunk(xField, yField, w, h int, flags byte, subchunks ...[]byte) []byte {
	return webpChunk("ANMF", makeANMFPayload(xField, yField, w-1, h-1, flags, 100, subchunks...))
}

func animChunk() []byte { return webpChunk("ANIM", make([]byte, 6)) }

func TestWebPCraftedBoundariesAccepted(t *testing.T) {
	rawAlpha := append([]byte{0x00}, make([]byte, 8*6)...)
	cases := []struct {
		name string
		data []byte
		w, h int
	}{
		{"simple_vp8_max", webpRIFF(vp8Chunk(10000, 2500)), 10000, 2500},
		{"simple_vp8l_max", webpRIFF(vp8lChunk(10000, 2500, false)), 10000, 2500},
		{"simple_vp8l_alpha", webpRIFF(vp8lChunk(1, 1, true)), 1, 1},
		{"vp8x_vp8_max_canvas", webpRIFF(vp8xChunk(10000, 2500, 0), vp8Chunk(10000, 2500)), 10000, 2500},
		{"vp8x_alpha_lossless_stream", webpRIFF(vp8xChunk(8, 6, wFlagAlpha), webpChunk("ALPH", []byte{0x01, 0xaa}), vp8Chunk(8, 6)), 8, 6},
		{"vp8x_alpha_raw_exact", webpRIFF(vp8xChunk(8, 6, wFlagAlpha), webpChunk("ALPH", rawAlpha), vp8Chunk(8, 6)), 8, 6},
		{"vp8x_vp8l_with_alpha_flag", webpRIFF(vp8xChunk(8, 6, wFlagAlpha), vp8lChunk(8, 6, true)), 8, 6},
		{"vp8x_vp8l_without_alpha", webpRIFF(vp8xChunk(8, 6, 0), vp8lChunk(8, 6, false)), 8, 6},
		{"vp8x_metadata_all", webpRIFF(vp8xChunk(8, 6, wFlagICC|wFlagExif|wFlagXMP), webpChunk("ICCP", []byte{1, 2}), vp8Chunk(8, 6), webpChunk("EXIF", []byte{3}), webpChunk("XMP ", []byte{4, 5})), 8, 6},
		{"vp8x_metadata_before_image", webpRIFF(vp8xChunk(8, 6, wFlagExif), webpChunk("EXIF", []byte{3}), vp8Chunk(8, 6)), 8, 6},
		{"animation_one_frame", webpRIFF(vp8xChunk(6, 6, wFlagAnim), animChunk(), anmfChunk(0, 0, 6, 6, 0, vp8Chunk(6, 6))), 6, 6},
		{"animation_partial_frame_offset", webpRIFF(vp8xChunk(10, 10, wFlagAnim), animChunk(), anmfChunk(2, 1, 4, 3, 0x2, vp8Chunk(4, 3))), 10, 10},
		{"animation_frame_alpha", webpRIFF(vp8xChunk(6, 6, wFlagAnim|wFlagAlpha), animChunk(), anmfChunk(0, 0, 6, 6, 0, webpChunk("ALPH", []byte{0x01, 0xbb}), vp8Chunk(6, 6))), 6, 6},
		{"animation_lossless_alpha_frame", webpRIFF(vp8xChunk(6, 6, wFlagAnim|wFlagAlpha), animChunk(), anmfChunk(0, 0, 6, 6, 0, vp8lChunk(6, 6, true))), 6, 6},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, h, err := parseWebP(tc.data)
			if err != nil {
				t.Fatalf("parseWebP rejected crafted valid header: %v", err)
			}
			if w != tc.w || h != tc.h {
				t.Fatalf("dims = %dx%d, want %dx%d", w, h, tc.w, tc.h)
			}
			img, err := Validate(tc.data, Options{})
			if err != nil {
				t.Fatalf("Validate rejected crafted valid header: %v", err)
			}
			if img.MIME != "image/webp" || img.Ext != "webp" || img.Width != tc.w || img.Height != tc.h {
				t.Fatalf("unexpected metadata: %+v", img)
			}
		})
	}
}

func TestWebPRejectsMalformedStructures(t *testing.T) {
	vp8ok := craftVP8Payload(8, 6)
	vp8lOK := craftVP8LPayload(8, 6, false)
	simpleVP8 := webpRIFF(webpChunk("VP8 ", vp8ok))
	simpleVP8L := webpRIFF(webpChunk("VP8L", vp8lOK))
	badVersion := append([]byte(nil), vp8lOK...)
	badVersion[4] |= 0x20 // version 字段位于 32 位字的 bit29..31，即第 5 字节 bit5..7

	setFirstPartition := func(payload []byte, firstPart uint32) []byte {
		var tag uint32 = 1<<4 | firstPart<<5
		return withVP8Tag(payload, tag)
	}
	oddPad := webpRIFF(webpChunk("VP8X", craftVP8XPayload(8, 6, wFlagExif)), webpChunk("VP8 ", vp8ok), webpChunk("EXIF", []byte{1, 2, 3}))
	badPad := append([]byte(nil), oddPad...)
	badPad[len(badPad)-1] = 0xFF // EXIF 载荷 3 字节后的填充字节必须为 0
	missingPad := append([]byte(nil), oddPad[:len(oddPad)-1]...)
	binary.LittleEndian.PutUint32(missingPad[4:8], uint32(len(missingPad)-8))

	badVP8XLen := craftVP8XPayload(8, 6, 0)[:9]
	badVP8XReservedBytes := craftVP8XPayload(8, 6, 0)
	badVP8XReservedBytes[2] = 1
	badVP8XFlagsHigh := craftVP8XPayload(8, 6, 0x80)
	badVP8XFlagsLow := craftVP8XPayload(8, 6, 0x01)

	badALPHReserved := []byte{0x41, 0x00, 0x00} // 最高 2 位保留位非 0
	badALPHComp := []byte{0x02, 0x00, 0x00}     // C=2 未定义
	badALPHPre := []byte{0x21, 0x00, 0x00}      // P=2 未定义
	shortRawAlpha := append([]byte{0x00}, make([]byte, 8*6-1)...)
	emptyLosslessAlpha := []byte{0x01}

	animBadRect := webpRIFF(vp8xChunk(6, 6, wFlagAnim), animChunk(), anmfChunk(2, 0, 4, 6, 0, vp8Chunk(4, 6)))
	animBadRectY := webpRIFF(vp8xChunk(6, 6, wFlagAnim), animChunk(), anmfChunk(0, 3, 6, 4, 0, vp8Chunk(6, 4)))
	animBadFrameDims := webpRIFF(vp8xChunk(6, 6, wFlagAnim), animChunk(), webpChunk("ANMF", makeANMFPayload(0, 0, 4, 4, 0, 100, vp8Chunk(6, 6))))
	animBadFlags := webpRIFF(vp8xChunk(6, 6, wFlagAnim), animChunk(), anmfChunk(0, 0, 6, 6, 0x04, vp8Chunk(6, 6)))
	animAlphaMismatchFlag := webpRIFF(vp8xChunk(6, 6, wFlagAnim), animChunk(), anmfChunk(0, 0, 6, 6, 0, webpChunk("ALPH", []byte{0x01, 0xaa}), vp8Chunk(6, 6)))
	animAlphaMissingFlag := webpRIFF(vp8xChunk(6, 6, wFlagAnim|wFlagAlpha), animChunk(), anmfChunk(0, 0, 6, 6, 0, vp8Chunk(6, 6)))

	type webpCase struct {
		name string
		data []byte
		want error // nil 表示期望 ErrInvalidImage
	}
	cases := []webpCase{
		{"empty", []byte{}, nil},
		{"too_short", []byte("RIFF"), nil},
		{"wrong_webp_fourcc", []byte("RIFF\x04\x00\x00\x00WEBQ"), nil},
		{"riff_size_smaller", func() []byte {
			d := append([]byte(nil), simpleVP8...)
			binary.LittleEndian.PutUint32(d[4:8], uint32(len(d)-9))
			return d
		}(), nil},
		{"riff_size_larger", func() []byte {
			d := append([]byte(nil), simpleVP8...)
			binary.LittleEndian.PutUint32(d[4:8], uint32(len(d)-7))
			return d
		}(), nil},
		{"trailing_byte", append(append([]byte(nil), simpleVP8...), 0), nil},
		{"trailing_html", append(append([]byte(nil), simpleVP8L...), []byte("<html></html>")...), nil},
		{"truncated_after_riff_header", append([]byte(nil), simpleVP8[:12]...), nil},
		{"unknown_first_chunk", webpRIFF(webpChunk("JUNK", []byte{1, 2})), nil},
		{"nonzero_padding_byte", badPad, nil},
		{"missing_padding_byte", missingPad, nil},
		{"simple_format_extra_chunk", webpRIFF(webpChunk("VP8 ", vp8ok), webpChunk("EXIF", []byte{1})), nil},
		{"vp8_header_truncated", webpRIFF(webpChunk("VP8 ", vp8ok[:9])), nil},
		{"vp8_not_keyframe", webpRIFF(webpChunk("VP8 ", withVP8Tag(vp8ok, uint32(vp8ok[0])|1))), nil},
		{"vp8_reserved_version", webpRIFF(webpChunk("VP8 ", withVP8Tag(vp8ok, uint32(vp8ok[0])|(4<<1)))), nil},
		{"vp8_show_frame_unset", webpRIFF(webpChunk("VP8 ", withVP8Tag(vp8ok, uint32(vp8ok[0])&^uint32(1<<4)))), nil},
		{"vp8_bad_start_code", webpRIFF(webpChunk("VP8 ", func() []byte {
			p := append([]byte(nil), vp8ok...)
			p[4] ^= 0xFF
			return p
		}())), nil},
		{"vp8_zero_dimensions", webpRIFF(vp8Chunk(0, 6)), nil},
		{"vp8_zero_first_partition", webpRIFF(webpChunk("VP8 ", setFirstPartition(vp8ok, 0))), nil},
		{"vp8_first_partition_overflow", webpRIFF(webpChunk("VP8 ", setFirstPartition(vp8ok, 100))), nil},
		{"vp8_width_over_limit", webpRIFF(vp8Chunk(10001, 6)), ErrDimensionLimit},
		{"vp8_height_over_limit", webpRIFF(vp8Chunk(6, 10001)), ErrDimensionLimit},
		{"vp8_product_over_limit", webpRIFF(vp8Chunk(10000, 2501)), ErrDimensionLimit},
		{"vp8_14bit_wrap_to_zero", webpRIFF(vp8Chunk(16384, 6)), nil},
		{"vp8l_bad_signature", webpRIFF(webpChunk("VP8L", func() []byte {
			p := append([]byte(nil), vp8lOK...)
			p[0] = 0x2e
			return p
		}())), nil},
		{"vp8l_header_only_no_stream", webpRIFF(webpChunk("VP8L", vp8lOK[:5])), nil},
		{"vp8l_version_nonzero", webpRIFF(webpChunk("VP8L", badVersion)), nil},
	}

	cases = append(cases,
		webpCase{"vp8l_width_over_limit", webpRIFF(vp8lChunk(10001, 6, false)), ErrDimensionLimit},
		webpCase{"vp8l_height_over_limit", webpRIFF(vp8lChunk(6, 10001, false)), ErrDimensionLimit},
		webpCase{"vp8l_product_over_limit", webpRIFF(vp8lChunk(10000, 2501, false)), ErrDimensionLimit},
		webpCase{"vp8x_wrong_length", webpRIFF(webpChunk("VP8X", badVP8XLen), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_reserved_low_bit", webpRIFF(webpChunk("VP8X", badVP8XFlagsLow), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_reserved_high_bit", webpRIFF(webpChunk("VP8X", badVP8XFlagsHigh), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_reserved_bytes", webpRIFF(webpChunk("VP8X", badVP8XReservedBytes), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_missing_bitstream", webpRIFF(vp8xChunk(8, 6, 0)), nil},
		webpCase{"vp8x_duplicate", webpRIFF(vp8xChunk(8, 6, 0), vp8xChunk(8, 6, 0), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_canvas_width_over_limit", webpRIFF(vp8xChunk(10001, 6, 0), vp8Chunk(10, 6)), ErrDimensionLimit},
		webpCase{"vp8x_canvas_product_over_limit", webpRIFF(vp8xChunk(10000, 2501, 0), vp8Chunk(10, 6)), ErrDimensionLimit},
		webpCase{"vp8x_vp8_dims_differ_from_canvas", webpRIFF(vp8xChunk(8, 6, 0), vp8Chunk(9, 6)), nil},
		webpCase{"vp8x_vp8l_dims_differ_from_canvas", webpRIFF(vp8xChunk(8, 6, 0), vp8lChunk(8, 7, false)), nil},
		webpCase{"vp8x_alpha_flag_without_alph", webpRIFF(vp8xChunk(8, 6, wFlagAlpha), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_alph_without_alpha_flag", webpRIFF(vp8xChunk(8, 6, 0), webpChunk("ALPH", []byte{0x01, 0xaa}), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_vp8l_alpha_flag_mismatch", webpRIFF(vp8xChunk(8, 6, 0), vp8lChunk(8, 6, true)), nil},
		webpCase{"vp8x_vp8l_with_alph", webpRIFF(vp8xChunk(8, 6, wFlagAlpha), webpChunk("ALPH", []byte{0x01, 0xaa}), vp8lChunk(8, 6, true)), nil},
		webpCase{"vp8x_alph_reserved_bits", webpRIFF(vp8xChunk(8, 6, wFlagAlpha), webpChunk("ALPH", badALPHReserved), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_alph_bad_compression", webpRIFF(vp8xChunk(8, 6, wFlagAlpha), webpChunk("ALPH", badALPHComp), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_alph_bad_preprocessing", webpRIFF(vp8xChunk(8, 6, wFlagAlpha), webpChunk("ALPH", badALPHPre), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_alph_raw_too_short", webpRIFF(vp8xChunk(8, 6, wFlagAlpha), webpChunk("ALPH", shortRawAlpha), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_alph_lossless_empty_stream", webpRIFF(vp8xChunk(8, 6, wFlagAlpha), webpChunk("ALPH", emptyLosslessAlpha), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_icc_flag_without_chunk", webpRIFF(vp8xChunk(8, 6, wFlagICC), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_iccp_without_flag", webpRIFF(vp8xChunk(8, 6, 0), webpChunk("ICCP", []byte{1}), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_iccp_after_image", webpRIFF(vp8xChunk(8, 6, wFlagICC), vp8Chunk(8, 6), webpChunk("ICCP", []byte{1})), nil},
		webpCase{"vp8x_duplicate_iccp", webpRIFF(vp8xChunk(8, 6, wFlagICC), webpChunk("ICCP", []byte{1}), webpChunk("ICCP", []byte{1}), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_exif_without_flag", webpRIFF(vp8xChunk(8, 6, 0), webpChunk("EXIF", []byte{1}), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_duplicate_exif", webpRIFF(vp8xChunk(8, 6, wFlagExif), webpChunk("EXIF", []byte{1}), webpChunk("EXIF", []byte{1}), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_xmp_without_flag", webpRIFF(vp8xChunk(8, 6, 0), webpChunk("XMP ", []byte{1}), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_exif_flag_without_chunk", webpRIFF(vp8xChunk(8, 6, wFlagExif), vp8Chunk(8, 6)), nil},
		webpCase{"vp8x_unknown_chunk", webpRIFF(vp8xChunk(8, 6, 0), vp8Chunk(8, 6), webpChunk("JUNK", []byte{1})), nil},
		webpCase{"vp8x_anim_chunk_in_still", webpRIFF(vp8xChunk(8, 6, 0), animChunk(), vp8Chunk(8, 6)), nil},
		webpCase{"anim_missing_anim_chunk", webpRIFF(vp8xChunk(6, 6, wFlagAnim), anmfChunk(0, 0, 6, 6, 0, vp8Chunk(6, 6))), nil},
		webpCase{"anim_no_frames", webpRIFF(vp8xChunk(6, 6, wFlagAnim), animChunk()), nil},
		webpCase{"anim_bad_anim_length", webpRIFF(vp8xChunk(6, 6, wFlagAnim), webpChunk("ANIM", []byte{1, 2, 3}), anmfChunk(0, 0, 6, 6, 0, vp8Chunk(6, 6))), nil},
		webpCase{"anim_duplicate_anim", webpRIFF(vp8xChunk(6, 6, wFlagAnim), animChunk(), anmfChunk(0, 0, 6, 6, 0, vp8Chunk(6, 6)), animChunk()), nil},
		webpCase{"anim_frame_x_exceeds_canvas", animBadRect, nil},
		webpCase{"anim_frame_y_exceeds_canvas", animBadRectY, nil},
		webpCase{"anim_frame_header_dims_differ", animBadFrameDims, nil},
		webpCase{"anim_anmf_reserved_flag_bits", animBadFlags, nil},
		webpCase{"anim_frame_alpha_without_flag", animAlphaMismatchFlag, nil},
		webpCase{"anim_alpha_flag_without_frame_alpha", animAlphaMissingFlag, nil},
		webpCase{"anim_anmf_truncated", webpRIFF(vp8xChunk(6, 6, wFlagAnim), animChunk(), webpChunk("ANMF", make([]byte, 15))), nil},
		webpCase{"anim_anmf_missing_bitstream", webpRIFF(vp8xChunk(6, 6, wFlagAnim), animChunk(), webpChunk("ANMF", makeANMFPayload(0, 0, 5, 5, 0, 100))), nil},
		webpCase{"anim_anmf_alph_with_vp8l", webpRIFF(vp8xChunk(6, 6, wFlagAnim|wFlagAlpha), animChunk(), anmfChunk(0, 0, 6, 6, 0, webpChunk("ALPH", []byte{0x01, 0xaa}), vp8lChunk(6, 6, true))), nil},
		webpCase{"anim_anmf_unknown_subchunk", webpRIFF(vp8xChunk(6, 6, wFlagAnim), animChunk(), anmfChunk(0, 0, 6, 6, 0, vp8Chunk(6, 6), webpChunk("JUNK", []byte{1}))), nil},
		webpCase{"anim_top_level_bitstream", webpRIFF(vp8xChunk(6, 6, wFlagAnim), animChunk(), vp8Chunk(6, 6)), nil},
		webpCase{"anim_top_level_alph", webpRIFF(vp8xChunk(6, 6, wFlagAnim|wFlagAlpha), animChunk(), webpChunk("ALPH", []byte{0x01, 0xaa}), anmfChunk(0, 0, 6, 6, 0, vp8Chunk(6, 6))), nil},
	)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.want
			if want == nil {
				want = ErrInvalidImage
			}
			if _, _, err := parseWebP(tc.data); err == nil {
				t.Fatalf("parseWebP accepted malformed sample %q", tc.name)
			} else if !errors.Is(err, want) {
				t.Errorf("parseWebP error = %v, want errors.Is(%v)", err, want)
			}
			img, err := Validate(tc.data, Options{})
			if err == nil {
				t.Fatalf("Validate accepted malformed sample %q as %+v", tc.name, img)
			}
		})
	}
}
