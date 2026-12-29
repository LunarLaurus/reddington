package permute

import (
	"math/rand"
	"slices"
	"strings"

	"reddington/internal/csrc"
)

// helper is one inline function kept as written beside the function under test: the item that holds it, where its body
// lies in that item's text, and the helper read on its own.
type helper struct {
	item       int
	member     int // the member of a class that holds it, or -1
	start, end int // the braces of the body, end being one past the closing one
	file       *csrc.File
}

// helpers finds the bodies that compile into the function but that no rewrite of it can reach: inline functions in
// front of it and members written inside a class.
func helpers(f *csrc.File) []helper {
	var out []helper
	var before strings.Builder
	for i, item := range f.Items {
		if item.Kind == csrc.Raw {
			out = append(out, bodies(i, -1, item.Text, before.String())...)
		}
		for m, v := range item.Members {
			out = append(out, bodies(i, m, v.Raw, before.String())...)
		}
		one := &csrc.File{Items: []*csrc.Item{item}, Func: &csrc.Func{Ret: "void", Name: "none_"}}
		text := one.String()
		if cut := strings.LastIndex(text, "void none_("); cut >= 0 {
			before.WriteString(text[:cut])
		}
	}
	return out
}

func bodies(item, member int, text, before string) []helper {
	var out []helper
	for open := 0; open < len(text); open++ {
		if text[open] != '{' || !strings.HasSuffix(strings.TrimRight(text[:open], " \t\r\n"), ")") {
			continue
		}
		depth, end := 0, open
		for ; end < len(text); end++ {
			if text[end] == '{' {
				depth++
			} else if text[end] == '}' {
				if depth--; depth == 0 {
					break
				}
			}
		}
		if end == len(text) {
			break
		}
		// The declaration starts after whatever closed the one before it.
		from := strings.LastIndexAny(text[:open], ";{}:") + 1
		head := strings.TrimSpace(text[from:open])
		head = strings.TrimPrefix(head, "inline ")
		if g, err := csrc.Parse(before + head + text[open:end+1] + "\n"); err == nil {
			out = append(out, helper{item: item, member: member, start: open, end: end + 1, file: g})
		}
		open = end
	}
	return out
}

// mutateHelper applies one rewrite that keeps the meaning to the body of one helper.
func mutateHelper(f *csrc.File, r *rand.Rand) (*csrc.File, string) {
	all := helpers(f)
	if len(all) == 0 {
		return nil, ""
	}
	h := all[r.Intn(len(all))]
	g, name := mutate(h.file, nil, r, true)
	if name == "" {
		return nil, ""
	}
	printed := (&csrc.File{Func: g.Func}).String()
	open := strings.Index(printed, "{")
	if open < 0 {
		return nil, ""
	}
	out := f.Clone()
	item := *out.Items[h.item]
	body := strings.TrimRight(printed[open:], "\r\n")
	if h.member < 0 {
		item.Text = item.Text[:h.start] + body + item.Text[h.end:]
	} else {
		item.Members = slices.Clone(item.Members)
		raw := item.Members[h.member].Raw
		item.Members[h.member].Raw = raw[:h.start] + body + raw[h.end:]
	}
	out.Items[h.item] = &item
	return out, "helper " + name
}
