package foreign

// A function with local objects that have destructors is shown with the frame the compiler built for unwinding, and with
// each constructor and destructor as a call. localObjects writes them as the declarations they came from, so that the
// compiler builds the frame again.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	savedList    = regexp.MustCompile(`(?m)^\s*(\w+) = ExceptionList;\n`)
	setList      = regexp.MustCompile(`(?m)^\s*ExceptionList = [^;\n]*;\n`)
	savedHandler = regexp.MustCompile(`(?m)^\s*(\w+) = (?:\(\w+ \*\))?&LAB_[0-9a-f]+;\n`)
	savedState   = regexp.MustCompile(`(?m)^\s*(\w+) = (?:\(\w+ \*\))?0xffffffff;\n`)
	builtObject  = regexp.MustCompile(`(?m)^([ \t]*)(C\w+)::(C\w+)\(\((C\w+) \*\)&(\w+)((?:,[^;\n]*)?)\);\n`)
	frameSlot    = regexp.MustCompile(`^(local_|[a-zA-Z]Stack_)([0-9a-f]+)$`)
)

// localLineOf matches the line that declares a local of that name.
func localLineOf(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^[ \t]*\w+(?: \w+)? \**` + regexp.QuoteMeta(name) + `(?: \[\d+\])?;\n`)
}

// localObjects reports false, and leaves the text as it was, where the frame holds something that it does not
// understand: the text then fails to compile, which says nothing false.
func localObjects(src string) (string, bool) {
	body := src
	drop := map[string]bool{}
	for _, re := range []*regexp.Regexp{savedList, savedHandler, savedState} {
		for _, m := range re.FindAllStringSubmatch(body, -1) {
			drop[m[1]] = true
		}
	}
	body = setList.ReplaceAllString(savedList.ReplaceAllString(body, ""), "")
	for name := range drop {
		q := regexp.QuoteMeta(name)
		// The state is also written in parts: name._0_1_ = 1.
		body = regexp.MustCompile(`(?m)^\s*`+q+`(?:\._\d+_\d+_)? = [^;\n]*;\n`).ReplaceAllString(body, "")
		body = localLineOf(name).ReplaceAllString(body, "")
		if regexp.MustCompile(`\b` + q + `\b`).MatchString(body) {
			return src, false
		}
	}
	objects := 0
	for {
		m := builtObject.FindStringSubmatchIndex(body)
		if m == nil {
			break
		}
		part := func(i int) string { return body[m[2*i]:m[2*i+1]] }
		indent, class, name := part(1), part(2), part(5)
		args := strings.TrimPrefix(part(6), ",")
		destroyed := regexp.MustCompile(`(?m)^[ \t]*` + class + `::~` + class + `\(\(` + class + ` \*\)&` + name + `\);\n`)
		if part(3) != class || part(4) != class || !destroyed.MatchString(body) {
			return src, false
		}
		line := indent + class + " " + name + ";\n"
		if args != "" {
			line = indent + class + " " + name + "(" + args + ");\n"
		}
		// The text is cut at the constructor so that only its own line changes.
		head := localLineOf(name).ReplaceAllString(body[:m[0]], "")
		tail := destroyed.ReplaceAllString(body[m[1]:], "")
		if class == "CString" { // a string read as a value is the pointer it holds
			tail = regexp.MustCompile(`([^&\w])`+name+`\b([^.\w])`).ReplaceAllString(tail, "${1}(int)(LPCTSTR)"+name+"${2}")
		}
		body = collection(head+line+tail, class, name)
		objects++
	}
	if objects == 0 {
		return src, false
	}
	return body, true
}

// typedCollections are the templates whose implicit destructor writes their own table of virtual functions over the one
// of the collection.
var typedCollections = map[string]string{
	"CObArray":  "CTypedPtrArray<CObArray, CObject*>",
	"CPtrArray": "CTypedPtrArray<CPtrArray, void*>",
	"CObList":   "CTypedPtrList<CObList, CObject*>",
	"CPtrList":  "CTypedPtrList<CPtrList, void*>",
}

// collection writes a collection that has its own table of virtual functions as the template it was, and the fields of
// an array, which a decompiler shows as neighbouring locals, as calls on it.
func collection(body, class, name string) string {
	template, ok := typedCollections[class]
	if !ok {
		return body
	}
	table := regexp.MustCompile(`(?m)^[ \t]*` + name + ` = (?:\([\w ]+\*+\))?\(?&(?:PTR|DAT)\w+\)?;\n`)
	if table.MatchString(body) {
		body = table.ReplaceAllString(body, "")
		body = strings.Replace(body, class+" "+name+";", template+" "+name+";", 1)
	}
	m := frameSlot.FindStringSubmatch(name)
	if m == nil || !strings.HasSuffix(class, "Array") {
		return body
	}
	at, err := strconv.ParseUint(m[2], 16, 32)
	if err != nil || at < 8 {
		return body
	}
	for back, call := range map[uint64]string{4: "(int)" + name + ".GetData()", 8: name + ".GetSize()"} {
		field := fmt.Sprintf(`\b(?:local_|[a-zA-Z]Stack_)%x\b`, at-back)
		body = regexp.MustCompile(`(?m)^[ \t]*\w+(?: \w+)? \**`+field[2:]+`;\n`).ReplaceAllString(body, "")
		body = regexp.MustCompile(field).ReplaceAllString(body, call)
	}
	return body
}
