package settings

import "sort"

// catalog holds every spec made by define, in declaration order, so the reference document and the consistency test see
// exactly what the commands use.
var catalog []Spec

// define records a spec in the catalog and returns it for use as a package variable.
func define(sp Spec) Spec {
	catalog = append(catalog, sp)
	return sp
}

// Catalog returns every declared setting, sorted by command and then key.
func Catalog() []Spec {
	out := append([]Spec(nil), catalog...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Command != out[j].Command {
			return out[i].Command < out[j].Command
		}
		return out[i].Key < out[j].Key
	})
	return out
}
