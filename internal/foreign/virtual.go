package foreign

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// A call through an object's table of functions is written by the decompiler as a call of a pointer read from it:
// (**(code **)(*obj + 0x14))(obj,a). Only a virtual call makes a compiler's code for that, so it is written as one, on
// a class that declares a function at that place in its table.

var throughTable = lex("(**(code**)")

var tableReads = [][]token{lex("*(int*)"), lex("*(undefined4*)"), lex("*(void**)"), lex("*(int**)"), lex("*")}

// starts is the length of want when l begins with it at i, or 0.
func starts(l []token, i int, want []token) int {
	if i+len(want) > len(l) {
		return 0
	}
	for k, t := range want {
		if l[i+k].text != t.text {
			return 0
		}
	}
	return len(want)
}

// operand is where the unary expression that begins at i ends: stars and casts, then a name or a bracket. -1 when there
// is none.
func operand(l []token, i int) int {
	for i < len(l) {
		switch {
		case l[i].text == "*":
			i++
		case l[i].text == "(":
			end := closing(l, i)
			if end < 0 {
				return -1
			}
			if l[end-1].text == "*" { // a cast: the operand follows
				i = end + 1
				continue
			}
			return end + 1
		case l[i].kind == 'a':
			return i + 1
		default:
			return -1
		}
	}
	return -1
}

// readThrough splits "(table + 0x14)" into the object whose table it reads and the place in the table.
func readThrough(t []token) (object []token, slot int, ok bool) {
	if n := len(t); n > 2 && t[0].text == "(" && closing(t, 0) == n-1 && t[n-2].text != "*" {
		t = t[1 : n-1]
		if n = len(t); n > 2 && t[n-2].text == "+" {
			off, err := strconv.ParseUint(t[n-1].text, 0, 32)
			if err != nil || off%4 != 0 || off > 4096 {
				return nil, 0, false
			}
			t, slot = t[:n-2], int(off/4)
		}
	}
	for _, read := range tableReads {
		if k := starts(t, 0, read); k > 0 && k < len(t) && operand(t, k) == len(t) {
			return t[k:], slot, true
		}
	}
	return nil, 0, false
}

// virtualCalls rewrites every call through a table that it can read, and returns the classes it declared for them. A
// call it cannot read stays as it was. Borland pushes the object with the arguments, so there a call that does not is
// a call through a plain table of functions; MSVC passes it in a register, which a decompiler may leave out.
func virtualCalls(family string, l []token) ([]token, []string) {
	var classes []string
	for i := 0; i < len(l); i++ {
		n := starts(l, i, throughTable)
		if n == 0 {
			continue
		}
		at := i + n
		after := operand(l, at)
		if after < 0 || after+1 >= len(l) || l[after].text != ")" || l[after+1].text != "(" {
			continue
		}
		object, slot, ok := readThrough(l[at:after])
		end := closing(l, after+1)
		if !ok || end < 0 {
			continue
		}
		args := list(l[after+2 : end])
		takes := len(args) > 0 && strings.TrimPrefix(text(args[0]), "(int)") == text(object)
		if takes {
			args = args[1:]
		} else if family == "borland" {
			continue
		}
		class := fmt.Sprintf("V%d_%d", slot, len(args))
		var typed, passed []string
		for _, a := range args {
			typed = append(typed, "int")
			passed = append(passed, "(int)("+text(a)+")")
		}
		declared := "struct " + class + " {"
		for k := range slot {
			declared += fmt.Sprintf(" virtual void v%d();", k)
		}
		declared += fmt.Sprintf(" virtual int v%d(%s); };", slot, strings.Join(typed, ", "))
		if !slices.Contains(classes, declared) {
			classes = append(classes, declared)
		}
		made := lex(fmt.Sprintf("((%s *)(%s))->v%d(%s)", class, text(object), slot, strings.Join(passed, ", ")))
		l = append(append(append([]token(nil), l[:i]...), made...), l[end+1:]...)
	}
	return l, classes
}
