package foreign

// The 16-bit rules turn the C that Ghidra's decompiler writes for a 16-bit program into a first draft a compiler of the
// period can read. The draft states what the function seems to do; only the gate says whether it is right.

import (
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Program16 is what the draft needs to know of the program's symbols.
type Program16 struct {
	// Data is the public data names by segment number and offset.
	Data map[int]map[int]string
	// Code is the public function names.
	Code map[string]bool
	// DGroup is the automatic data segment's number: its data is near, every other data segment's is far.
	DGroup int
	// String returns the NUL-terminated text at a data address, when there is one. It may be nil.
	String func(segment, offset int) (string, bool)
	// Declared are the functions the system headers declare, by upper-case name; see HeaderNames16.
	Declared map[string]Declaration16
	// Known is what the project's matched sources declare. It may be nil.
	Known *Known16
}

// Declaration16 is a function a header declares.
type Declaration16 struct {
	Name, Header string
	// Parameters is how many arguments it takes; -1 when it takes any number.
	Parameters int
}

var declaration = regexp.MustCompile(`(?m)^[\w \t*]+\b(?:WINAPI|PASCAL|__pascal)[ \t*]+(\w+)[ \t]*\(([^;{]*)\)`)

// parameters counts a prototype's parameter list.
func parameters(list string) int {
	switch list = strings.TrimSpace(list); {
	case list == "" || strings.Contains(list, "..."):
		return -1
	case list == "void" || list == "VOID":
		return 0
	}
	return arguments(list + ")")
}

// arguments counts what is between a call's parenthesis and the one that closes it.
func arguments(after string) int {
	depth, commas, empty := 0, 0, true
	for _, c := range after {
		switch {
		case c == '(' || c == '[':
			depth++
		case (c == ')' || c == ']') && depth > 0:
			depth--
		case c == ')':
			if empty {
				return 0
			}
			return commas + 1
		case c == ',' && depth == 0:
			commas++
		}
		if c != ' ' && c != '\n' {
			empty = false
		}
	}
	return -1
}

// HeaderNames16 reads the functions a header of the period declares. A pascal call's symbol is upper case, which is all the
// program kept of it, so they are found by that.
func HeaderNames16(header16, text16 string) map[string]Declaration16 {
	out := map[string]Declaration16{}
	for _, m := range declaration.FindAllStringSubmatch(text16, -1) {
		out[strings.ToUpper(m[1])] = Declaration16{Name: m[1], Header: header16, Parameters: parameters(m[2])}
	}
	return out
}

var (
	header16   = regexp.MustCompile(`^// ([0-9a-f]+:[0-9a-f]{4})`)
	unused     = regexp.MustCompile(`(?m)^ *[\w ]+[ *]+unaff_[CDES]S;\n`)
	selector   = regexp.MustCompile(`,unaff_[CDES]S\b`)
	farPair    = regexp.MustCompile(`\b(\w+) = \((\w+) \*\)CONCAT22\([^,()]+,\(\w+ \*\)(0x[0-9a-f]+|[0-9]+)\);`)
	plus       = regexp.MustCompile(`\*\((\w+) \*\)\((\w+) \+ (-?0x[0-9a-f]+)\)`)
	widened    = regexp.MustCompile(`\bZEXT24\(([^()]+|\([^()]*\))\)`)
	call       = regexp.MustCompile(`\b([A-Z][A-Z0-9_]+)\(`)
	codeVar    = regexp.MustCompile(`(?m)^( +)code \*(\w+);$`)
	stacked    = regexp.MustCompile(`\(\(long\)\(unaff_SS\) << 16 \| \(unsigned\)\(([^()]+)\)\)`)
	loaded     = regexp.MustCompile(`(?m)^ *unaff_[CDES]S = [^;]*;\n`)
	register   = regexp.MustCompile(`\bunaff_[CDES]S\b`)
	farBuilt   = regexp.MustCompile(`(?m)\b(\w+) = \(([\w ]+?) \*\)CONCAT22\(`)
	part16     = regexp.MustCompile(`\b(\w+)\._([0-9]+)_([124])_`)
	absolute   = regexp.MustCompile(`\*\((\w+) \*\)0x([0-9a-f]+)`)
	labelled16 = regexp.MustCompile(`\bDAT_([0-9a-f]{4})_([0-9a-f]{4})\b`)
	word       = regexp.MustCompile(`\b[A-Za-z_]\w*\b`)
	warning    = regexp.MustCompile(`(?m)^ */\* WARNING.*\*/\n`)
	text16     = regexp.MustCompile(`\bs_\w*_([0-9a-f]{4})_([0-9a-f]{4})\b(?: \+ (0x[0-9a-f]+|[0-9]+)\b)?`)
	nameless   = regexp.MustCompile(`\b(?:DAT|PTR)_(?:\w+_)?([0-9a-f]{4})_[0-9a-f]{4}\b`)
)

// types are Ghidra's type names, in the types of a 16-bit compiler.
var types = map[string]string{
	"undefined": "unsigned char", "undefined1": "unsigned char", "undefined2": "int", "undefined4": "long",
	"ulong": "unsigned long", "ushort": "unsigned short", "sbyte": "signed char", "longdouble": "long double",
	"true": "1", "false": "0",
	"byte": "unsigned char", "word": "unsigned", "dword": "unsigned long", "uint": "unsigned", "uint3": "unsigned long", "int3": "long", "bool": "int",
}

var conventions = strings.NewReplacer("__cdecl16far", "__far", "__cdecl16near", "__near", "__stdcall16far", "__far __pascal")

// at is the data name at an offset: the automatic data segment's first, then the only other segment that has one.
func (p Program16) at(offset int) string {
	if n := p.Data[p.DGroup][offset]; n != "" {
		return n
	}
	found := ""
	for _, names := range p.Data {
		if n := names[offset]; n != "" {
			if found != "" {
				return ""
			}
			found = n
		}
	}
	return found
}

func hex(s string) int {
	v, _ := strconv.ParseUint(s, 16, 32)
	return int(v) //nolint:gosec // G115: at most 32 bits of an address
}

// segment is the number of the segment a selector stands for: Ghidra loads them at 0x1000 and then every 8.
func segment(selector string) int { return (hex(selector)-0x1000)/8 + 1 }

// intrinsics are the functions the compiler knows itself under /Oi: a declaration without their prototype is refused.
var intrinsics = map[string]bool{
	"memcpy": true, "memset": true, "memcmp": true, "_fmemcpy": true, "_fmemset": true, "_fmemcmp": true,
	"strcpy": true, "strcat": true, "strcmp": true, "strlen": true, "abs": true, "labs": true, "sqrt": true,
}

// parts rewrites Ghidra's piece of a variable, name._offset_size_, as an element of the variable seen as that size.
func parts16(s string) string {
	m := part16.FindStringSubmatch(s)
	offset, _ := strconv.Atoi(m[2])
	size, _ := strconv.Atoi(m[3])
	if offset%size != 0 {
		return s
	}
	of := map[int]string{1: "char", 2: "int", 4: "long"}[size]
	return "((" + of + " *)&" + m[1] + ")[" + strconv.Itoa(offset/size) + "]"
}

// farPointers gives a local its far pointer type where Ghidra assembles it from a selector and an offset into a 32-bit
// number. The data at the offset is named when only one segment names it.
func (p Program16) farPointers(body string) string {
	for _, m := range farPair.FindAllStringSubmatch(body, -1) {
		offset, _ := strconv.ParseInt(m[3], 0, 32)
		value := m[3]
		if n := p.at(int(offset)); n != "" {
			value = "&" + n
		}
		body = strings.ReplaceAll(body, m[0], m[1]+" = ("+m[2]+" __far *)"+value+";")
		declared := regexp.MustCompile(`(?m)^( +)(?:undefined4|long) ` + regexp.QuoteMeta(m[1]) + `;$`)
		body = declared.ReplaceAllString(body, "${1}"+m[2]+" __far *"+m[1]+";")
	}
	return body
}

// indexed names the data of an access at a variable plus a constant offset, which is how the decompiler writes an
// element of an array whose segment register it lost.
func (p Program16) indexed(body string) string {
	return plus.ReplaceAllStringFunc(body, func(s string) string {
		m := plus.FindStringSubmatch(s)
		offset, _ := strconv.ParseInt(m[3], 0, 32)
		at := int(uint16(offset)) //nolint:gosec // G115: a negative offset is its 16 bits
		name := p.at(at)
		if at < 0x100 || name == "" {
			return s
		}
		far := ""
		if p.Data[p.DGroup][at] == "" {
			far = "__far "
		}
		return "*(" + m[1] + " " + far + "*)((char " + far + "*)&" + name + " + " + m[2] + ")"
	})
}

var farAssigned = regexp.MustCompile(`(?m)^ +(\w+) = \(([\w ]+) __far \*\)`)

// farLocals makes a local pointer far when it is given a far address.
func farLocals(body string) string {
	for _, m := range farAssigned.FindAllStringSubmatch(body, -1) {
		declared := regexp.MustCompile(`(?m)^( +` + regexp.QuoteMeta(m[2]) + ` )\*(` + regexp.QuoteMeta(m[1]) + `;)$`)
		body = declared.ReplaceAllString(body, "${1}__far *${2}")
	}
	return body
}

// builtPointers gives a local its far pointer type where Ghidra assembles the address from parts it does not know.
func builtPointers(body string) string {
	for _, m := range farBuilt.FindAllStringSubmatch(body, -1) {
		body = strings.ReplaceAll(body, m[0], m[1]+" = ("+m[2]+" __far *)CONCAT22(")
		declared := regexp.MustCompile(`(?m)^( +)(?:undefined4|long) ` + regexp.QuoteMeta(m[1]) + `;$`)
		body = declared.ReplaceAllString(body, "${1}"+m[2]+" __far *"+m[1]+";")
	}
	return body
}

// Adopt returns the draft of one function's export, under a header naming flags.
func (p Program16) Adopt(export, flags string) string {
	address := ""
	if m := header16.FindStringSubmatch(export); m != nil {
		address = m[1]
		_, export, _ = strings.Cut(export, "\n")
	}
	body := strings.TrimLeft(warning.ReplaceAllString(conventions.Replace(unused.ReplaceAllString(export, "")), ""), "\n")
	// What loads a segment register has no C.
	body = loaded.ReplaceAllString(selector.ReplaceAllString(body, ""), "")
	body = part16.ReplaceAllStringFunc(body, parts16)
	body = builtPointers(p.farPointers(body))
	body = text16.ReplaceAllStringFunc(body, func(s string) string {
		m := text16.FindStringSubmatch(s)
		more, _ := strconv.ParseInt(m[3], 0, 32)
		if p.String != nil {
			if v, ok := p.String(segment(m[1]), hex(m[2])+int(more)); ok {
				return cString(v)
			}
		}
		return s
	})
	body = labelled16.ReplaceAllStringFunc(body, func(s string) string {
		m := labelled16.FindStringSubmatch(s)
		if n := p.Data[segment(m[1])][hex(m[2])]; n != "" {
			return n
		}
		return s
	})
	body = absolute.ReplaceAllStringFunc(body, func(s string) string {
		m := absolute.FindStringSubmatch(s)
		if n := p.at(hex(m[2])); n != "" {
			return "*(" + m[1] + " *)&" + n
		}
		return s
	})
	data := map[string]int{}
	for segment, names := range p.Data {
		for _, n := range names {
			data[n] = segment
		}
	}
	// A name whose address is taken and converted is an array of what it was converted to; one read as an int is an int.
	arrays := map[string]string{}
	for n := range data {
		// Most names are not in this body, and each costs compiled expressions.
		if !strings.Contains(body, n) {
			continue
		}
		q := regexp.QuoteMeta(n)
		body = regexp.MustCompile(`\*\(int \*\)&`+q+`\b`).ReplaceAllString(body, n)
		// An array only when the address is all that is ever taken of it: not read through, and never named bare.
		cast := regexp.MustCompile(`(^|[^*\w])\((\w+) \*\)&` + q + `\b`)
		every := regexp.MustCompile(`\b` + q + `\b`)
		if m := cast.FindAllStringSubmatch(body, -1); len(m) > 0 && len(m) == len(every.FindAllString(body, -1)) {
			arrays[n] = m[0][2]
			body = cast.ReplaceAllString(body, "${1}(${2} *)"+n)
		}
	}
	body = stackNames(wideOwn.ReplaceAllString(body, "*(long *)&${1}"))
	// Ghidra writes _name for a wider access than the name's own type.
	body = word.ReplaceAllStringFunc(body, func(w string) string {
		if n, wide := strings.CutPrefix(w, "_"); wide {
			if _, ok := data[n]; ok {
				return "*(long *)&" + n
			}
		}
		return w
	})
	for n, segment := range data {
		// Most names are not in this body, and each costs compiled expressions.
		if !strings.Contains(body, n) {
			continue
		}
		if segment != p.DGroup {
			q := regexp.QuoteMeta(n)
			body = regexp.MustCompile(`\((\w+) \*\)(&?`+q+`\b)`).ReplaceAllString(body, "(${1} __far *)${2}")
			body = regexp.MustCompile(`\*\((\w+) __far \*\)&`+q+`\b = `).ReplaceAllString(body, "*(${1} __far *)&"+n+" = ")
		}
	}
	body = p.indexed(body)
	body = word.ReplaceAllStringFunc(body, func(w string) string {
		if t, ok := types[w]; ok {
			return t
		}
		return w
	})
	body = farLocals(body)
	body = operators(body)
	body, long := longCalls(body)
	body = joinWords(body)
	body = widened.ReplaceAllString(body, "(unsigned long)(unsigned)(${1})")
	// A far address of a local is the local's address; any other use of a segment register has no C.
	body = register.ReplaceAllString(stacked.ReplaceAllString(body, "(${1})"), "0")
	body = strings.ReplaceAll(codeVar.ReplaceAllString(body, "${1}int (__far *${2})();"), "(code *)", "(int (__far *)())")
	var headers []string
	rewritten, done := strings.Builder{}, 0
	for _, m := range call.FindAllStringSubmatchIndex(body, -1) {
		d, ok := p.Declared[body[m[2]:m[3]]]
		// A call the export gives the wrong number of arguments would not compile against the prototype.
		if !ok || d.Parameters >= 0 && d.Parameters != arguments(body[m[1]:]) {
			continue
		}
		if line := `#include "` + d.Header + `"`; !slices.Contains(headers, line) {
			headers = append(headers, line)
		}
		rewritten.WriteString(body[done:m[0]] + d.Name + "(")
		done = m[1]
	}
	body = rewritten.String() + body[done:]
	used := map[string]bool{}
	for _, w := range word.FindAllString(body, -1) {
		used[w] = true
	}
	self := ""
	if head, _, ok := strings.Cut(body, "("); ok {
		if f := word.FindAllString(head, -1); len(f) > 0 {
			self = f[len(f)-1]
		}
	}
	var externs, statics, calls, shapes []string
	for _, m := range nameless.FindAllStringSubmatch(body, -1) {
		far := "__far "
		if segment(m[1]) == p.DGroup {
			far = ""
		}
		name := far + m[0]
		if dereferenced(body, m[0]) {
			name = far + "*" + m[0]
		}
		if line := "static int " + name + ";"; !slices.Contains(statics, line) {
			statics = append(statics, line)
		}
	}
	for _, n := range slices.Sorted(maps.Keys(used)) {
		if p.Known != nil && n != self {
			if h, ok := p.Known.Headers[n]; ok {
				if line := `#include "` + h + `"`; !slices.Contains(headers, line) {
					headers = append(headers, line)
				}
				continue
			}
			_, isData := data[n]
			if _, declared := p.Declared[n]; declared {
				continue
			}
			if line, ok := p.Known.Lines[n]; ok && (isData || p.Code[n] && !intrinsics[n]) && fits(line, body, n) {
				headers = p.Known.need(line, headers)
				for _, d := range p.Known.types(line) {
					if !slices.Contains(shapes, d) {
						shapes = append(shapes, d)
					}
				}
				if isData {
					externs = append(externs, line)
				} else {
					calls = append(calls, line)
				}
				continue
			}
		}
		if segment, ok := data[n]; ok {
			far := "__far "
			if segment == p.DGroup {
				far = ""
			}
			if strings.Contains(body, "(*"+n+")(") {
				externs = append(externs, "extern void (__far *"+far+n+")();")
			} else if t, ok := arrays[n]; ok {
				if to, known := types[t]; known {
					t = to
				}
				externs = append(externs, "extern "+t+" "+far+n+"[];")
			} else {
				externs = append(externs, "extern int "+far+n+";")
			}
		} else if p.Code[n] && n != self && !intrinsics[n] {
			result := "int"
			// A statement of its own: what comes before it ends the one before.
			alone := regexp.MustCompile(`(?:[;{}]|\belse)\s*` + regexp.QuoteMeta(n) + `\(`)
			if len(alone.FindAllString(body, -1)) == len(regexp.MustCompile(`\b`+regexp.QuoteMeta(n)+`\(`).FindAllString(body, -1)) {
				result = "void"
			}
			if long[n] {
				result = "long"
			}
			calls = append(calls, "extern "+result+" __far "+n+"();")
		}
	}
	if p.Known != nil {
		if given, ok := p.Known.declare(body, self); ok {
			line := p.Known.Lines[self]
			body, headers = given, p.Known.need(line, headers)
			for _, d := range p.Known.types(line) {
				if !slices.Contains(shapes, d) {
					shapes = append(shapes, d)
				}
			}
		}
	}
	head := "// " + address + " OPEN flags=" + flags + "\n"
	if len(headers) > 0 {
		if _, windows := p.Declared["GETDC"]; windows && !slices.Contains(headers, `#include "windows.h"`) {
			headers = append(headers, `#include "windows.h"`)
		}
		slices.SortFunc(headers, func(a, b string) int {
			if first := `#include "windows.h"`; a == first || b == first {
				if a == first {
					return -1
				}
				return 1
			}
			return strings.Compare(a, b)
		})
		head += strings.Join(headers, "\n") + "\n"
	}
	if all := slices.Concat(shapes, externs, statics, calls); len(all) > 0 {
		head += strings.Join(all, "\n") + "\n\n"
	}
	return head + body
}

// dereferenced says whether the body reads or writes through a name, which makes it a pointer.
func dereferenced(body, name string) bool {
	return regexp.MustCompile(`(?:[=(,!&|+\-]|^|[;{}])\s*\*` + regexp.QuoteMeta(name) + `\b`).MatchString(body)
}

// fits says whether the body can be compiled against a learned declaration: every call passes as many arguments as it
// takes, the result of a void one is not used, and an array is not assigned or calculated with.
func fits(line, body, name string) bool {
	q := regexp.QuoteMeta(name)
	_, list, called := strings.Cut(line, name+"(")
	if !called {
		if !strings.Contains(line, name+"[") {
			return true
		}
		return !regexp.MustCompile(`\b` + q + ` (?:=[^=]|[*/%] |<<|>>)|[\w)\]] [-*/%] ` + q + `\b[^\[]`).MatchString(body)
	}
	list = strings.TrimSuffix(list, ");")
	want, least := parameters(list), 0
	if fixed, variadic := strings.CutSuffix(list, "..."); variadic {
		least = len(split(strings.TrimRight(fixed, ", ")))
	}
	void := regexp.MustCompile(`\bvoid (?:__far |__pascal |__cdecl )*` + q + `\(`).MatchString(line)
	cast := regexp.MustCompile(`\((?:unsigned|signed|char|int|long|struct)\b[\w *]*\)\s*$`)
	statement := regexp.MustCompile(`(?:^|[;{}):]|\belse)\s*$`)
	for _, m := range regexp.MustCompile(`\b`+q+`\(`).FindAllStringIndex(body, -1) {
		passed := arguments(body[m[1]:])
		if want >= 0 && passed != want || passed < least {
			return false
		}
		// A parenthesis before the call closes a condition, or a cast of its value.
		if void && (!statement.MatchString(body[:m[0]]) || cast.MatchString(body[:m[0]])) {
			return false
		}
	}
	return true
}

// cString writes text as a C string literal.
func cString(s string) string {
	q := strconv.QuoteToASCII(s)
	return strings.ReplaceAll(q, `\x`, `" "\x`)
}
