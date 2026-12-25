package progress

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// KV is one key and value of an Obj.
type KV struct {
	Key   string
	Value any
}

// Obj is a JSON object that keeps the order of its keys, as a Python dict does.
type Obj []KV

// Set replaces the value of a key, or appends the key.
func (o *Obj) Set(key string, value any) {
	for i := range *o {
		if (*o)[i].Key == key {
			(*o)[i].Value = value
			return
		}
	}
	*o = append(*o, KV{key, value})
}

// Get returns the value of a key.
func (o Obj) Get(key string) (any, bool) {
	for _, kv := range o {
		if kv.Key == key {
			return kv.Value, true
		}
	}
	return nil, false
}

// pyFloat writes a float as Python's repr does: the shortest text that reads back as the same number, always with a point or
// an exponent, and an exponent only below 1e-4 or from 1e16.
func pyFloat(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	if f == 0 {
		if math.Signbit(f) {
			return "-0.0"
		}
		return "0.0"
	}
	sci := strconv.FormatFloat(f, 'e', -1, 64) // d.ddde+XX
	mant, expText, _ := strings.Cut(sci, "e")
	exp, _ := strconv.Atoi(expText)
	neg := strings.HasPrefix(mant, "-")
	digits := strings.ReplaceAll(strings.TrimPrefix(mant, "-"), ".", "")
	var out string
	switch {
	case exp < -4 || exp >= 16:
		out = digits[:1]
		if len(digits) > 1 {
			out += "." + digits[1:]
		}
		sign := "+"
		if exp < 0 {
			sign, exp = "-", -exp
		}
		out += fmt.Sprintf("e%s%02d", sign, exp)
	case exp < 0:
		out = "0." + strings.Repeat("0", -exp-1) + digits
	case exp+1 >= len(digits):
		out = digits + strings.Repeat("0", exp+1-len(digits)) + ".0"
	default:
		out = digits[:exp+1] + "." + digits[exp+1:]
	}
	if neg {
		out = "-" + out
	}
	return out
}

// quote writes a JSON string as Python's json.dumps does: control characters and quotes escaped, everything else as it is when
// ascii is false, and non-ASCII as \uXXXX (with surrogate pairs) when it is true.
func quote(s string, ascii bool) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r < 0x20:
			fmt.Fprintf(&b, `\u%04x`, r)
		case r > 0x7e && ascii && r < 0x10000:
			fmt.Fprintf(&b, `\u%04x`, r)
		case r >= 0x10000 && ascii:
			r -= 0x10000
			fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// scalar writes a value that has no members.
func scalar(v any, ascii bool) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		if x {
			return "true"
		}
		return "false"
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case *int:
		if x == nil {
			return "null"
		}
		return strconv.Itoa(*x)
	case float64:
		return pyFloat(x)
	case string:
		return quote(x, ascii)
	}
	panic(fmt.Sprintf("progress: no JSON form for %T", v))
}

// Compact is json.dumps(value, ensure_ascii=False, separators=(",", ":")).
func Compact(v any) string {
	switch x := v.(type) {
	case Obj:
		parts := make([]string, len(x))
		for i, kv := range x {
			parts[i] = quote(kv.Key, false) + ":" + Compact(kv.Value)
		}
		return "{" + strings.Join(parts, ",") + "}"
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = Compact(e)
		}
		return "[" + strings.Join(parts, ",") + "]"
	}
	return scalar(v, false)
}

// Dump is the report text: JSON with one line per list item, so that a report with every function stays small and still readable.
func Dump(data Obj) string {
	var parts []string
	for _, kv := range data {
		if list, ok := kv.Value.([]any); ok && len(list) > 0 {
			items := make([]string, len(list))
			for i, e := range list {
				items[i] = Compact(e)
			}
			parts = append(parts, fmt.Sprintf(`"%s": [`+"\n%s\n]", kv.Key, strings.Join(items, ",\n")))
		} else {
			parts = append(parts, fmt.Sprintf(`"%s": %s`, kv.Key, Compact(kv.Value)))
		}
	}
	return "{\n" + strings.Join(parts, ",\n") + "\n}\n"
}

// Indented is json.dumps(value, indent=2) with its default ensure_ascii.
func Indented(v any, level int) string {
	pad, inner := strings.Repeat("  ", level), strings.Repeat("  ", level+1)
	switch x := v.(type) {
	case Obj:
		if len(x) == 0 {
			return "{}"
		}
		parts := make([]string, len(x))
		for i, kv := range x {
			parts[i] = inner + quote(kv.Key, true) + ": " + Indented(kv.Value, level+1)
		}
		return "{\n" + strings.Join(parts, ",\n") + "\n" + pad + "}"
	case []any:
		if len(x) == 0 {
			return "[]"
		}
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = inner + Indented(e, level+1)
		}
		return "[\n" + strings.Join(parts, ",\n") + "\n" + pad + "]"
	}
	return scalar(v, true)
}
