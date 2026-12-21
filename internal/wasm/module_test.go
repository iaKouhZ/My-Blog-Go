package wasm

import (
	"bytes"
)

func uleb(v uint64) []byte {
	var b []byte
	for {
		c := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			c |= 0x80
		}
		b = append(b, c)
		if v == 0 {
			return b
		}
	}
}

func sleb64(v int64) []byte {
	var b []byte
	for {
		c := byte(v & 0x7f)
		v >>= 7
		done := (v == 0 && c&0x40 == 0) || (v == -1 && c&0x40 != 0)
		if !done {
			c |= 0x80
		}
		b = append(b, c)
		if done {
			return b
		}
	}
}

func section(id byte, payload []byte) []byte {
	return append(append([]byte{id}, uleb(uint64(len(payload)))...), payload...)
}

func vec(items ...[]byte) []byte {
	out := uleb(uint64(len(items)))
	for _, item := range items {
		out = append(out, item...)
	}
	return out
}

func wasmString(s string) []byte { return append(uleb(uint64(len(s))), []byte(s)...) }

type testModuleConfig struct {
	exportName string
	output     string
	withLog    bool
	infinite   bool
	memoryMin  uint32
}

// buildTestModule 生成严格符合 MVP 编码的最小模块，供 wazero 真正编译与执行测试。
func buildTestModule(cfg testModuleConfig) []byte {
	if cfg.exportName == "" {
		cfg.exportName = "hook_front_footer"
	}
	if cfg.memoryMin == 0 {
		cfg.memoryMin = 1
	}
	var out bytes.Buffer
	out.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})
	typeAlloc := []byte{0x60, 0x01, 0x7f, 0x01, 0x7f}
	typeHandler := []byte{0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7e}
	typeLog := []byte{0x60, 0x06, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f}
	if cfg.withLog {
		out.Write(section(1, vec(typeAlloc, typeHandler, typeLog)))
	} else {
		out.Write(section(1, vec(typeAlloc, typeHandler)))
	}
	if cfg.withLog {
		imp := append(wasmString("env"), wasmString("log_write")...)
		imp = append(imp, 0x00, 0x02)
		out.Write(section(2, vec(imp)))
	}
	out.Write(section(3, vec([]byte{0x00}, []byte{0x01})))
	limits := []byte{0x00}
	limits = append(limits, uleb(uint64(cfg.memoryMin))...)
	out.Write(section(5, vec(limits)))
	// 可变全局 i32 堆指针，初始指向 32768，验证内存限额由运行时而非 guest 自己控制。
	global := []byte{0x7f, 0x01, 0x41}
	global = append(global, sleb64(32768)...)
	global = append(global, 0x0b)
	out.Write(section(6, vec(global)))
	allocIndex := uint64(1)
	handlerIndex := uint64(2)
	if !cfg.withLog {
		allocIndex, handlerIndex = 0, 1
	}
	memExport := append(wasmString("memory"), 0x02, 0x00)
	allocExport := append(wasmString("alloc"), 0x00)
	allocExport = append(allocExport, uleb(allocIndex)...)
	handlerExport := append(wasmString(cfg.exportName), 0x00)
	handlerExport = append(handlerExport, uleb(handlerIndex)...)
	out.Write(section(7, vec(memExport, allocExport, handlerExport)))

	// alloc(size): old=global; global += size; return old
	allocInstr := []byte{0x01, 0x01, 0x7f, 0x23, 0x00, 0x21, 0x01, 0x23, 0x00, 0x20, 0x00, 0x6a, 0x24, 0x00, 0x20, 0x01, 0x0b}
	allocBody := append(uleb(uint64(len(allocInstr))), allocInstr...)
	dataBase := 100
	outputPtr := 200
	dataLen := 0
	var handlerInstr []byte
	if cfg.infinite {
		handlerInstr = []byte{0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x00, 0x0b}
	} else {
		handlerInstr = []byte{0x00, 0x42}
		packed := int64(uint64(outputPtr) | uint64(len(cfg.output))<<32)
		handlerInstr = append(handlerInstr, sleb64(packed)...)
		handlerInstr = append(handlerInstr, 0x0b)
		dataLen = outputPtr - dataBase + len(cfg.output)
	}
	if cfg.withLog {
		prefix := []byte{}
		add6 := func(ptr, length int) {
			prefix = append(prefix, 0x41)
			prefix = append(prefix, sleb64(int64(ptr))...)
			prefix = append(prefix, 0x41)
			prefix = append(prefix, sleb64(int64(length))...)
		}
		add6(100, len("test.action"))
		add6(120, len("success"))
		add6(140, len("detail"))
		prefix = append(prefix, 0x10, 0x00, 0x1a)
		handlerInstr = append(append([]byte{0x00}, prefix...), handlerInstr[1:]...)
		if len("detail")+len(cfg.output)+outputPtr+dataBase > dataLen {
			dataLen = outputPtr - dataBase + len(cfg.output)
		}
	}
	handlerBody := append(uleb(uint64(len(handlerInstr))), handlerInstr...)
	out.Write(section(10, vec(allocBody, handlerBody)))
	if dataLen > 0 {
		buf := make([]byte, dataLen)
		copy(buf[100-dataBase:], []byte("test.action"))
		copy(buf[120-dataBase:], []byte("success"))
		copy(buf[140-dataBase:], []byte("detail"))
		copy(buf[outputPtr-dataBase:], []byte(cfg.output))
		offsets := []byte{0x41}
		offsets = append(offsets, sleb64(int64(dataBase))...)
		offsets = append(offsets, 0x0b)
		seg := append([]byte{0x00}, offsets...)
		seg = append(seg, uleb(uint64(len(buf)))...)
		seg = append(seg, buf...)
		out.Write(section(11, vec(seg)))
	}
	return out.Bytes()
}
