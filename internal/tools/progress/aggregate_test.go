package progress

import (
	"encoding/json"
	"testing"
)

func unitFrom(t *testing.T, label, report string) unitResult {
	t.Helper()
	u := unitResult{version: "v", prefix: label, title: label, label: label}
	if err := json.Unmarshal([]byte(report), &u.report); err != nil {
		t.Fatal(err)
	}
	return u
}

func TestTheSumsOfSeveralPrograms(t *testing.T) {
	a := unitFrom(t, "a", `{"states":{"functions":4,"matched":1},
		"parts":[{"key":"program","label":"Own","basis":"reproduced","functions":2,"bytes":10,"matched":1,"matched_bytes":4,"passed":1,"passed_bytes":4}],
		"modules":[{"name":"one.cpp","count":3,"matched":1,"bytes":30,"matched_bytes":10},{"name":"two.cpp","count":2,"matched":0,"bytes":5,"matched_bytes":0}],
		"help":{"order":[0,1]},
		"flags":[{"flags":"/O2","count":1}],
		"history":[["2026-01-01T00:00:00Z",1,4],["2026-03-01T00:00:00Z",2,8]]}`)
	b := unitFrom(t, "b", `{"states":{"functions":null,"matched":2},
		"modules":[{"name":"b.cpp","count":1,"matched":0,"bytes":8,"matched_bytes":0}],"help":{"order":[0]},
		"flags":[{"flags":"/O1","count":3},{"flags":"/O2","count":1}],
		"history":[["2026-02-01T01:00:00+01:00",5,50]]}`)
	got := aggregate([]unitResult{a, b})
	want := map[string]string{
		"history": `[["2026-01-01T00:00:00Z",1,4],["2026-02-01T01:00:00+01:00",6,54],["2026-03-01T00:00:00Z",7,58]]`,
		"flags":   `[{"count":3,"flags":"/O1"},{"count":2,"flags":"/O2"}]`,
		// A figure one program does not know stays unknown.
		"states": `{"asm_signed":null,"asm_stated":null,"functions":null,"matched":3,"not_attempted":null,"open_unscored":null,"partial":null,"stub":null,"types_unknown":null}`,
		// The program with no tables is named, and left out of the parts.
		"parts_missing": `["b"]`,
		// Each program's first file, the smaller one first, then the second ones.
		"help": `[{"bytes_left":8,"label":"b","left":1,"name":"b.cpp","prefix":"b","version":"v"},` +
			`{"bytes_left":20,"label":"a","left":2,"name":"one.cpp","prefix":"a","version":"v"},` +
			`{"bytes_left":5,"label":"a","left":2,"name":"two.cpp","prefix":"a","version":"v"}]`,
	}
	var read map[string]any
	if err := json.Unmarshal([]byte(Dump(got)), &read); err != nil {
		t.Fatal(err)
	}
	for key, expected := range want {
		b, err := json.Marshal(read[key])
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != expected {
			t.Errorf("%s: %s, want %s", key, b, expected)
		}
	}
}
