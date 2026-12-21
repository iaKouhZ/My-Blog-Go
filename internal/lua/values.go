package lua

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"unicode/utf8"

	glua "github.com/yuin/gopher-lua"
)

// 跨语言数据边界：Go 值只以普通 Lua 表/标量拷贝进入沙箱，Lua 返回值只允许
// nil/bool/string/table，绝不把 Go 指针、函数、userdata 暴露给脚本，也不把 Lua 表引用带回 Go。
const (
	maxValueDepth    = 16
	maxValueNodes    = 4096
	maxValueBytes    = 1 << 20 // 单次上下文/返回值累计字符串字节上限
	maxReturnKeySize = 128
	maxExactInt      = int64(1) << 53
)

type valueCounter struct {
	nodes int
	bytes int
}

func (c *valueCounter) addNode() error {
	c.nodes++
	if c.nodes > maxValueNodes {
		return errors.New("数据结构节点数超过上限")
	}
	return nil
}

func (c *valueCounter) addBytes(n int) error {
	c.bytes += n
	if c.bytes > maxValueBytes {
		return errors.New("内容字节数超过上限")
	}
	return nil
}

func goStringToLua(s string, c *valueCounter) (glua.LValue, error) {
	if !utf8.ValidString(s) {
		return nil, errors.New("字符串不是合法 UTF-8")
	}
	if err := c.addBytes(len(s)); err != nil {
		return nil, err
	}
	return glua.LString(s), nil
}

func intToLua(n int64) (glua.LValue, error) {
	if n > maxExactInt || n < -maxExactInt {
		return nil, errors.New("整数超出 Lua 精确表示范围")
	}
	return glua.LNumber(n), nil
}

// goToLua 把 Go 上下文值深拷贝为 Lua 值。支持 nil、bool、string、[]byte（按 UTF-8 字符串）、
// 整数/浮点、任意切片/数组、字符串键 map；结构体、指针、函数、通道等一律拒绝。
func goToLua(L *glua.LState, value any, depth int, c *valueCounter) (glua.LValue, error) {
	if depth > maxValueDepth {
		return nil, errors.New("上下文表嵌套过深")
	}
	if err := c.addNode(); err != nil {
		return nil, err
	}
	switch v := value.(type) {
	case nil:
		return glua.LNil, nil
	case bool:
		if v {
			return glua.LTrue, nil
		}
		return glua.LFalse, nil
	case string:
		return goStringToLua(v, c)
	case []byte:
		if v == nil {
			return glua.LNil, nil
		}
		return goStringToLua(string(v), c)
	case int:
		return intToLua(int64(v))
	case int8:
		return intToLua(int64(v))
	case int16:
		return intToLua(int64(v))
	case int32:
		return intToLua(int64(v))
	case int64:
		return intToLua(v)
	case uint:
		if uint64(v) > uint64(maxExactInt) {
			return nil, errors.New("整数超出 Lua 精确表示范围")
		}
		return glua.LNumber(v), nil
	case uint8:
		return glua.LNumber(v), nil
	case uint16:
		return glua.LNumber(v), nil
	case uint32:
		return glua.LNumber(v), nil
	case uint64:
		if v > uint64(maxExactInt) {
			return nil, errors.New("整数超出 Lua 精确表示范围")
		}
		return glua.LNumber(v), nil
	case float32:
		f := float64(v)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, errors.New("浮点数必须为有限值")
		}
		return glua.LNumber(f), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, errors.New("浮点数必须为有限值")
		}
		return glua.LNumber(v), nil
	}

	rv := reflect.ValueOf(value)
	switch rv.Kind() {
	case reflect.String:
		return goStringToLua(rv.String(), c)
	case reflect.Slice, reflect.Array:
		if rv.Kind() == reflect.Slice && rv.IsNil() {
			return glua.LNil, nil
		}
		if rv.Kind() == reflect.Slice && rv.Type().Elem().Kind() == reflect.Uint8 {
			return goStringToLua(string(rv.Bytes()), c)
		}
		tbl := L.NewTable()
		for i := 0; i < rv.Len(); i++ {
			item, err := goToLua(L, rv.Index(i).Interface(), depth+1, c)
			if err != nil {
				return nil, err
			}
			if item != glua.LNil {
				tbl.RawSetInt(i+1, item)
			}
		}
		return tbl, nil
	case reflect.Map:
		if rv.IsNil() {
			return glua.LNil, nil
		}
		if rv.Type().Key().Kind() != reflect.String {
			return nil, errors.New("上下文表只支持字符串键 map")
		}
		tbl := L.NewTable()
		iter := rv.MapRange()
		for iter.Next() {
			key := iter.Key().String()
			if !utf8.ValidString(key) {
				return nil, errors.New("上下文表的键不是合法 UTF-8")
			}
			if err := c.addBytes(len(key)); err != nil {
				return nil, err
			}
			item, err := goToLua(L, iter.Value().Interface(), depth+1, c)
			if err != nil {
				return nil, err
			}
			if item != glua.LNil {
				tbl.RawSetString(key, item)
			}
		}
		return tbl, nil
	default:
		return nil, errors.New("上下文表包含不支持的值类型")
	}
}

// returnCounter 把 Lua 返回值转换为独立的 Go 结构，并限制深度、节点、字节数与循环引用。
type returnCounter struct {
	nodes    int
	bytes    int
	visiting map[*glua.LTable]bool
}

func newReturnCounter() *returnCounter {
	return &returnCounter{visiting: make(map[*glua.LTable]bool)}
}

func (c *returnCounter) addNode() error {
	c.nodes++
	if c.nodes > maxValueNodes {
		return errors.New("返回值节点数超过上限")
	}
	return nil
}

func (c *returnCounter) addBytes(n int) error {
	c.bytes += n
	if c.bytes > maxValueBytes {
		return errors.New("返回值字节数超过上限")
	}
	return nil
}

func (c *returnCounter) toGo(lv glua.LValue, depth int) (any, error) {
	if depth > maxValueDepth {
		return nil, errors.New("返回值嵌套过深")
	}
	if err := c.addNode(); err != nil {
		return nil, err
	}
	if lv == nil {
		return nil, errors.New("返回值不是合法 Lua 值")
	}
	switch v := lv.(type) {
	case *glua.LNilType:
		return nil, nil
	case glua.LBool:
		return bool(v), nil
	case glua.LString:
		s := string(v)
		if !utf8.ValidString(s) {
			return nil, errors.New("返回值字符串不是合法 UTF-8")
		}
		if err := c.addBytes(len(s)); err != nil {
			return nil, err
		}
		return s, nil
	case *glua.LTable:
		if c.visiting[v] {
			return nil, errors.New("返回值包含循环表引用")
		}
		c.visiting[v] = true
		defer delete(c.visiting, v)
		return c.tableToGo(v, depth)
	default:
		// 只报告类型名，不输出 Lua 对象地址/内容；number、function、userdata、thread、channel 均拒绝。
		return nil, fmt.Errorf("返回值类型不允许: %s", lv.Type().String())
	}
}

type rawLuaEntry struct {
	key   glua.LValue
	value glua.LValue
}

func (c *returnCounter) tableToGo(tbl *glua.LTable, depth int) (any, error) {
	var entries []rawLuaEntry
	tbl.ForEach(func(k, v glua.LValue) {
		entries = append(entries, rawLuaEntry{key: k, value: v})
	})
	if len(entries) == 0 {
		return map[string]any{}, nil
	}

	allStrings := true
	allInts := true
	intKeys := make(map[int]struct{}, len(entries))
	strKeys := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		switch k := e.key.(type) {
		case glua.LString:
			allInts = false
			s := string(k)
			if !utf8.ValidString(s) || len(s) > maxReturnKeySize {
				return nil, errors.New("返回值表的字符串键非法或过长")
			}
			if err := c.addBytes(len(s)); err != nil {
				return nil, err
			}
			if _, dup := strKeys[s]; dup {
				return nil, errors.New("返回值表含重复键")
			}
			strKeys[s] = struct{}{}
		case glua.LNumber:
			allStrings = false
			n := float64(k)
			if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || n < 1 || n > float64(maxValueNodes) {
				return nil, errors.New("返回值表的数字键必须为正整数数组下标")
			}
			idx := int(n)
			if _, dup := intKeys[idx]; dup {
				return nil, errors.New("返回值表含重复键")
			}
			intKeys[idx] = struct{}{}
		default:
			return nil, errors.New("返回值表的键只允许字符串或正整数下标")
		}
	}

	if allStrings {
		out := make(map[string]any, len(entries))
		for _, e := range entries {
			key, ok := e.key.(glua.LString)
			if !ok {
				return nil, errors.New("返回值表的键类型不一致")
			}
			val, err := c.toGo(e.value, depth+1)
			if err != nil {
				return nil, err
			}
			out[string(key)] = val
		}
		return out, nil
	}
	if allInts {
		out := make([]any, len(entries))
		for _, e := range entries {
			num, ok := e.key.(glua.LNumber)
			if !ok {
				return nil, errors.New("返回值表的键类型不一致")
			}
			idx := int(float64(num))
			if idx < 1 || idx > len(entries) {
				return nil, errors.New("返回值表的数组下标必须从 1 开始连续")
			}
			val, err := c.toGo(e.value, depth+1)
			if err != nil {
				return nil, err
			}
			out[idx-1] = val
		}
		return out, nil
	}
	return nil, errors.New("返回值表不能混用字符串键与数字下标")
}
