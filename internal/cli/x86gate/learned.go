package x86gate

// --learn: what the project's matched sources already declare, used the same way by search, adopt, draft and shapes.
// What is learned stays in the run, but for sweep --learned-header (learnedinto.go).

import (
	"reddington/internal/adapters/x86/draft"
	"reddington/internal/foreign"
	"reddington/internal/learn"
)

// learnedHeader is what the matched sources under dirs declare, as a header. It is "" with no folder given.
func learnedHeader(dirs []string) (string, error) {
	if len(dirs) == 0 {
		return "", nil
	}
	set, err := learn.Load(dirs)
	if err != nil {
		return "", err
	}
	return set.Header(), nil
}

// declaredCalls is how the matched sources under dirs say their functions are called.
func declaredCalls(dirs []string) (map[uint32]draft.Known, error) {
	header, err := learnedHeader(dirs)
	if err != nil {
		return nil, err
	}
	out := map[uint32]draft.Known{}
	for _, s := range foreign.NewHeader(header).Signatures() {
		if s.Convention == "__fastcall" {
			continue // which arguments take registers depends on their types
		}
		out[s.Address] = draft.Known{Object: s.Convention == "__thiscall", Stack: len(s.Params),
			Pops: s.Convention != "__cdecl"}
	}
	return out, nil
}

// teach adds to every function's drafts each draft again with the declarations that matched sources make.
func teach(work []*drafts, learned *learn.Set) {
	for _, w := range work {
		for _, d := range []*drafts{w, w.other} {
			if d == nil {
				continue
			}
			for _, t := range d.texts {
				if taught, changed := learned.Teach(t); changed {
					d.texts = append(d.texts, taught)
				}
			}
		}
	}
}
