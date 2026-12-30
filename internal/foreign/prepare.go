package foreign

// Rules on a decompiler's text before it is read as tokens. They follow the lines that it writes: a declaration, an
// assignment and a return each stand on their own.

import (
	"regexp"
	"strings"
)

var (
	thunkName     = regexp.MustCompile(`\bthunk_(FUN_[0-9a-f]{8})\b`)
	stringName    = regexp.MustCompile(`\b[su]_\w*?_([0-9a-fA-F]{8})\b`)
	labelAddress  = regexp.MustCompile(`&LAB_([0-9a-fA-F]{8})\b`)
	floatGlobal   = regexp.MustCompile(`\b_?(FLOAT|DOUBLE)_([0-9a-fA-F]{8})\b`)
	ownThis       = regexp.MustCompile(`(?m)^  ([A-Za-z_]\w*)[\w ]*?[ *]+this;$`)
	thisWord      = regexp.MustCompile(`\bthis\b`)
	nullCast      = regexp.MustCompile(`\((?:[A-Za-z_]\w*\s+)*[A-Za-z_]\w*\s*\*+\s*\)0x0\b`)
	headLine      = regexp.MustCompile(`(?s)^\s*(.*?)\b(?:__thiscall|__fastcall|__stdcall|__cdecl)?\s*([A-Za-z_~][\w:~]*)\s*\((.*)\)\s*$`)
	localLine     = regexp.MustCompile(`(?m)^  ([A-Za-z_][\w ]*?\s*\**)\s*\b([A-Za-z_]\w*);$`)
	arrayLine     = regexp.MustCompile(`(?m)^  ([A-Za-z_][\w ]*?\s*\**)\s*\b([A-Za-z_]\w*) \[\d+\];$`)
	assignLine    = regexp.MustCompile(`(?m)^(\s*)(\*?)([A-Za-z_]\w*(?:\[\w+\])?) = ([^;{}]+);$`)
	returnLine    = regexp.MustCompile(`(?m)^(\s*)return ([^;{}]+);$`)
	storeLine     = regexp.MustCompile(`(?m)^(\s*)\*\(([A-Za-z_][\w ]*?[ *]*)\*\)(\([^=;]*\)|[A-Za-z_]\w*) = ([^;{}]+);$`)
	floatStored   = regexp.MustCompile(`\b([A-Za-z_]\w*) = \([A-Za-z_]\w* \*+\)\(float\)([A-Za-z_]\w*);`)
	derefCompare  = regexp.MustCompile(`(\*(?:\([A-Za-z_]\w* \*\))?(?:\([^()]*\)|[A-Za-z_]\w*) [!=]= )(DAT_[0-9a-f]{8})\b`)
	namedCompare  = regexp.MustCompile(`\b([A-Za-z_]\w*) [=!]= (DAT_[0-9a-f]{8})\b`)
	castCompare   = regexp.MustCompile(`\(([A-Za-z_]\w* \*+)\)[^;&|=!\n]*? [=!]= (DAT_[0-9a-f]{8})\b`)
	derefGlobal   = regexp.MustCompile(`(?:^|[\s(=])\*(DAT_[0-9a-f]{8})\b`)
	calledGlobal  = regexp.MustCompile(`\(\*(DAT_[0-9a-f]{8})\)\(`)
	plainNumber   = regexp.MustCompile(`^-?(0x[0-9a-fA-F]+|[0-9]+)$`)
	globalOnly    = regexp.MustCompile(`^DAT_[0-9a-f]{8}$`)
	integralNames = regexp.MustCompile(`^(?:(?:unsigned|signed) )?(?:int|char|short|long)$`)
)

// castable reports whether a value can be cast to the type: a pointer or a whole number, never a structure.
func castable(to string) bool {
	return strings.HasSuffix(to, "*") || integralNames.MatchString(to) || (scalars[to] != "" && integralNames.MatchString(scalars[to]))
}

// prepare rewrites the text of one function, and returns the types of the globals that the way it uses them shows, by
// the name that the source will have.
func prepare(src string) (string, map[string]string) {
	src = thunkName.ReplaceAllString(src, "$1")
	// A string keeps its address: a literal would be another copy, which the gate cannot resolve.
	src = stringName.ReplaceAllString(src, "((char *)&DAT_$1)")
	src = labelAddress.ReplaceAllString(src, "&DAT_$1") // the address of a label is that of a thing, not a jump
	globals := map[string]string{}
	src = floatGlobal.ReplaceAllStringFunc(src, func(s string) string {
		m := floatGlobal.FindStringSubmatch(s)
		globals["g_"+m[2]] = strings.ToLower(m[1])
		return "DAT_" + m[2]
	})
	// a local the decompiler calls "this", an object it could not place, is a local like any other
	for _, m := range ownThis.FindAllStringSubmatch(src, -1) {
		if m[1] != "return" {
			src = thisWord.ReplaceAllLiteralString(src, "self_")
			break
		}
	}
	src = nullCast.ReplaceAllString(src, "0")
	return conversions(src, globals), globals
}

// conversions writes those that C++ asks for where the decompiler, which writes C, leaves them out.
func conversions(src string, globals map[string]string) string {
	open := strings.IndexByte(src, '{')
	if open < 0 {
		return src
	}
	head, body := src[:open], src[open:]
	types := map[string]string{}
	result := ""
	if m := headLine.FindStringSubmatch(strings.TrimSpace(comments.ReplaceAllString(head, ""))); m != nil {
		result = strings.TrimSpace(m[1])
		for _, a := range strings.Split(m[3], ",") {
			a = strings.TrimSpace(a)
			if cut := strings.LastIndexAny(a, " *"); cut >= 0 {
				types[a[cut+1:]] = strings.TrimSpace(a[:cut+1])
			}
		}
	}
	for _, m := range localLine.FindAllStringSubmatch(body, -1) {
		if t := strings.TrimSpace(m[1]); t != "return" && t != "goto" && !strings.HasPrefix(t, "return ") {
			types[m[2]] = t
		}
	}
	elements := map[string]string{} // an element is written through the array's name as a value through a pointer
	for _, m := range arrayLine.FindAllStringSubmatch(body, -1) {
		elements[m[2]] = strings.TrimSpace(m[1])
	}
	body = floatStored.ReplaceAllString(body, "*(float *)&$1 = $2;")
	// what a global is compared with, read through or called through types it
	pointed := map[string]string{}
	for _, m := range castCompare.FindAllStringSubmatch(body, -1) {
		pointed[m[2]] = m[1]
	}
	for _, m := range namedCompare.FindAllStringSubmatch(body, -1) {
		if t := types[m[1]]; strings.HasSuffix(t, "*") {
			pointed[m[2]] = t
		}
	}
	for _, m := range derefGlobal.FindAllStringSubmatch(body, -1) {
		pointed[m[1]] = "int *"
	}
	for _, m := range calledGlobal.FindAllStringSubmatch(body, -1) {
		pointed[m[1]] = anyFunction
	}
	for name, t := range pointed {
		types[name] = t
		globals["g_"+name[len("DAT_"):]] = t
	}
	// A value is cast only where it is plain that C++ would not take it: between a pointer and a number. Where its type
	// is not known from here, the text stands as it is.
	fits := func(to, value string) bool {
		from := types[value]
		switch {
		case !castable(to) || strings.HasPrefix(value, "("+to+")"):
			return true
		case strings.HasSuffix(to, "*"):
			if plainNumber.MatchString(value) {
				return value == "0"
			}
			if globalOnly.MatchString(value) {
				return strings.HasSuffix(pointed[value], "*")
			}
			return from == "" || from == to || !castable(from)
		}
		return !strings.HasSuffix(from, "*") && !strings.HasPrefix(value, "&") && !strings.HasPrefix(value, "\"") &&
			!strings.HasPrefix(value, "((char *)&")
	}
	body = storeLine.ReplaceAllStringFunc(body, func(line string) string {
		m := storeLine.FindStringSubmatch(line)
		if to := strings.TrimSpace(m[2]); !fits(to, m[4]) {
			return m[1] + "*(" + m[2] + "*)" + m[3] + " = (" + to + ")(" + m[4] + ");"
		}
		return line
	})
	body = derefCompare.ReplaceAllStringFunc(body, func(line string) string {
		m := derefCompare.FindStringSubmatch(line)
		if !strings.HasSuffix(pointed[m[2]], "*") {
			return line
		}
		return m[1] + "(int)" + m[2]
	})
	body = assignLine.ReplaceAllStringFunc(body, func(line string) string {
		m := assignLine.FindStringSubmatch(line)
		to, ok := types[m[3]]
		if array, _, indexed := strings.Cut(m[3], "["); indexed {
			to, ok = elements[array]
		}
		if ok && m[2] == "*" {
			to, ok = strings.CutSuffix(to, "*")
			to = strings.TrimSpace(to)
		}
		if !ok || fits(to, m[4]) {
			return line
		}
		return m[1] + m[2] + m[3] + " = (" + to + ")(" + m[4] + ");"
	})
	if result != "" && result != "void" {
		body = returnLine.ReplaceAllStringFunc(body, func(line string) string {
			m := returnLine.FindStringSubmatch(line)
			if fits(result, m[2]) {
				return line
			}
			return m[1] + "return (" + result + ")(" + m[2] + ");"
		})
	}
	return head + body
}

var comments = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`)
