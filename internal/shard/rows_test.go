package shard

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"reddington/internal/protocol"
)

func rowFixtures() []protocol.ResultRow {
	return []protocol.ResultRow{
		{Name: "func_0001", Key: "aaa", Outcome: "match", Cached: false, Score: 100, Shape: "AB", BuildError: false, Regression: false, ElapsedMS: 12, ToolchainHash: "tool-1"},
		{Name: "func_0002", Key: "bbb", Outcome: "miss", Cached: true, Score: -3, Shape: "CD", BuildError: true, Regression: true, ElapsedMS: 34, ToolchainHash: "tool-2"},
	}
}

func TestWriteRowsReadRowsRoundTrip(t *testing.T) {
	rows := rowFixtures()
	var buf bytes.Buffer
	if err := WriteRows(&buf, rows); err != nil {
		t.Fatalf("WriteRows: %v", err)
	}
	if !strings.HasSuffix(buf.String(), "\n") {
		t.Fatal("WriteRows did not terminate the last JSONL line")
	}
	got, err := ReadRows(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("ReadRows: %v", err)
	}
	if !reflect.DeepEqual(got, rows) {
		t.Fatalf("rows = %#v, want %#v", got, rows)
	}

	var empty bytes.Buffer
	if err := WriteRows(&empty, nil); err != nil {
		t.Fatalf("WriteRows(nil): %v", err)
	}
	if empty.Len() != 0 {
		t.Fatalf("WriteRows(nil) wrote %q", empty.String())
	}
	got, err = ReadRows(bytes.NewReader(nil))
	if err != nil {
		t.Fatalf("ReadRows(empty): %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("ReadRows(empty) = %#v, want no rows", got)
	}
}

func TestReadRowsAcceptsReorderedFieldsAndWhitespace(t *testing.T) {
	line := `{ "name" : "func_1", "key" : "abc", "outcome" : "match", "cached" : false, "score" : 1, "shape" : "AB", "build_error" : false, "regression" : false, "elapsed_ms" : 2, "toolchain_hash" : "tool" }` + "\n"
	rows, err := ReadRows(strings.NewReader(line))
	if err != nil {
		t.Fatalf("ReadRows rejected a valid JSONL row: %v", err)
	}
	want := []protocol.ResultRow{{Name: "func_1", Key: "abc", Outcome: "match", Score: 1, Shape: "AB", ElapsedMS: 2, ToolchainHash: "tool"}}
	if !reflect.DeepEqual(rows, want) {
		t.Fatalf("rows = %#v, want %#v", rows, want)
	}
}

func TestWriteRowsReportsWriterError(t *testing.T) {
	want := errors.New("disk full")
	err := WriteRows(errorWriter{want: want}, rowFixtures())
	if !errors.Is(err, want) {
		t.Fatalf("WriteRows error = %v, want %v", err, want)
	}
}

type errorWriter struct{ want error }

func (w errorWriter) Write([]byte) (int, error) { return 0, w.want }

func TestReadRowsRejectsMalformedInput(t *testing.T) {
	cases := []struct {
		name string
		data string
	}{
		{"invalid json", "{not json}\n"},
		{"blank line", "{\"key\":\"a\"}\n\n"},
		{"whitespace line", "{\"key\":\"a\"}\n   \n"},
		{"null row", "null\n"},
		{"array row", "[]\n"},
		{"scalar row", "42\n"},
		{"unknown field", "{\"key\":\"a\",\"surprise\":1}\n"},
		{"duplicate key field", "{\"key\":\"a\",\"key\":\"b\"}\n"},
		{"truncated field", "{\"key\":\"a\"\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := ReadRows(strings.NewReader(tc.data))
			if err == nil {
				t.Fatalf("ReadRows accepted %s: %#v", tc.name, rows)
			}
			if rows != nil {
				t.Fatalf("ReadRows returned %d partial rows on error", len(rows))
			}
		})
	}
}

func TestMergeRowsSortsAndCopies(t *testing.T) {
	a := []protocol.ResultRow{{Key: "z", Name: "z-name"}, {Key: "b", Name: "b-name"}}
	b := []protocol.ResultRow{{Key: "m", Name: "m-name"}}
	got, err := MergeRows([][]protocol.ResultRow{a, b})
	if err != nil {
		t.Fatalf("MergeRows: %v", err)
	}
	want := []protocol.ResultRow{{Key: "b", Name: "b-name"}, {Key: "m", Name: "m-name"}, {Key: "z", Name: "z-name"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("merged rows = %#v, want %#v", got, want)
	}
	before := append([]protocol.ResultRow(nil), got...)
	got[0].Name = "mutated" // the b row, copied from a[1]
	if a[1].Name != "b-name" {
		t.Fatal("merged rows alias the input shards")
	}
	a[0].Name = "also mutated" // the z row, now at got[2]
	if !reflect.DeepEqual(got[1], before[1]) || !reflect.DeepEqual(got[2], before[2]) {
		t.Fatal("input shard mutation changed the merged result")
	}
}

func TestMergeRowsFailsClosed(t *testing.T) {
	cases := []struct {
		name   string
		shards [][]protocol.ResultRow
	}{
		{"no shards", nil},
		{"empty shard list", [][]protocol.ResultRow{}},
		{"nil shard", [][]protocol.ResultRow{{{Key: "a"}}, nil}},
		{"empty shard", [][]protocol.ResultRow{{{Key: "a"}}, {}}},
		{"duplicate across shards", [][]protocol.ResultRow{{{Key: "a"}}, {{Key: "a"}}}},
		{"duplicate within shard", [][]protocol.ResultRow{{{Key: "a"}, {Key: "a"}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := MergeRows(tc.shards)
			if err == nil {
				t.Fatalf("MergeRows accepted %s: %#v", tc.name, rows)
			}
			if rows != nil {
				t.Fatalf("MergeRows returned %d partial rows on error", len(rows))
			}
			if !strings.Contains(err.Error(), "merge") {
				t.Fatalf("error %q does not describe a merge failure", err)
			}
		})
	}
}

func FuzzReadRows(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte("{\"name\":\"a\",\"key\":\"k\",\"outcome\":\"match\"}\n"))
	f.Add([]byte("{bad json}\n"))
	f.Add([]byte("{\"key\":\"a\"}\n\n{\"key\":\"b\"}\n"))
	f.Add([]byte(strings.Repeat("x", 70000)))
	f.Fuzz(func(t *testing.T, data []byte) {
		rows, err := ReadRows(bytes.NewReader(data))
		if err != nil && rows != nil {
			t.Fatalf("ReadRows returned %d partial rows on error %v", len(rows), err)
		}
		if err == nil {
			for _, row := range rows {
				_ = row.Key
			}
		}
	})
}
