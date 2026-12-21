package lua

import (
	"errors"
	"fmt"
	"strings"

	glua "github.com/yuin/gopher-lua"
)

// gopher-lua 没有可用的硬堆内存上限；为了拦住最直接的单条指令内存放大
// （string.rep("a", 1e9)、string.format("%1000000000s", ...)），这里用有界实现替换
// string.rep 与 string.format。拼接运算符、string.gsub、table.concat 等仍可能放大内存，
// 因此这只是一层缓解而不是内存隔离；应用层仍应限制 L2 插件数量并只安装可信插件。
const (
	maxBuiltinStringBytes = 1 << 20
	maxFormatPatternBytes = 64 << 10
	maxFormatFieldWidth   = 4096
)

func installBoundedStringBuiltins(L *glua.LState) error {
	strTbl, ok := L.GetGlobal("string").(*glua.LTable)
	if !ok {
		return errors.New("string library missing")
	}
	strTbl.RawSetString("rep", L.NewFunction(safeStringRep))
	strTbl.RawSetString("format", L.NewFunction(safeStringFormat))
	return nil
}

func safeStringRep(L *glua.LState) int {
	s := L.CheckString(1)
	n := L.CheckInt(2)
	if n <= 0 || len(s) == 0 {
		L.Push(glua.LString(""))
		return 1
	}
	if len(s) > maxBuiltinStringBytes || n > maxBuiltinStringBytes/len(s) {
		L.RaiseError("string.rep: result exceeds memory guard")
		return 0
	}
	L.Push(glua.LString(strings.Repeat(s, n)))
	return 1
}

func safeStringFormat(L *glua.LState) int {
	format := L.CheckString(1)
	if len(format) > maxFormatPatternBytes {
		L.RaiseError("string.format: format string too long")
		return 0
	}
	if err := checkFormatBounds(format); err != nil {
		L.RaiseError("string.format: %s", err.Error())
		return 0
	}
	top := L.GetTop()
	args := make([]any, 0, max(top-1, 0))
	for i := 2; i <= top; i++ {
		args = append(args, L.Get(i))
	}
	// 与 gopher-lua 原始实现一致：忽略多余的参数，避免 fmt 输出 %!(EXTRA ...)。
	npat := strings.Count(format, "%") - strings.Count(format, "%%")
	if npat < 0 {
		npat = 0
	}
	if npat < len(args) {
		args = args[:npat]
	}
	out := fmt.Sprintf(format, args...)
	if len(out) > maxBuiltinStringBytes {
		L.RaiseError("string.format: result exceeds memory guard")
		return 0
	}
	L.Push(glua.LString(out))
	return 1
}

// checkFormatBounds 在调用 fmt.Sprintf 前拒绝动态宽度/精度与超大宽度，避免单次分配巨量内存。
func checkFormatBounds(format string) error {
	expansion := 0
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			continue
		}
		i++
		if i >= len(format) {
			break
		}
		if format[i] == '%' {
			continue
		}
		for i < len(format) && strings.ContainsRune("-+# 0", rune(format[i])) {
			i++
		}
		if i < len(format) && format[i] == '*' {
			return errors.New("dynamic width is not allowed")
		}
		width := 0
		for i < len(format) && format[i] >= '0' && format[i] <= '9' {
			width = width*10 + int(format[i]-'0')
			if width > maxFormatFieldWidth {
				return errors.New("format width exceeds limit")
			}
			i++
		}
		precision := 0
		if i < len(format) && format[i] == '.' {
			i++
			if i < len(format) && format[i] == '*' {
				return errors.New("dynamic precision is not allowed")
			}
			for i < len(format) && format[i] >= '0' && format[i] <= '9' {
				precision = precision*10 + int(format[i]-'0')
				if precision > maxFormatFieldWidth {
					return errors.New("format precision exceeds limit")
				}
				i++
			}
		}
		expansion += width + precision + 8
		if expansion > maxBuiltinStringBytes {
			return errors.New("format expansion exceeds limit")
		}
		// i 现在指向转换动词（或其后的任意字节）；外层循环再前进一步。
	}
	return nil
}
