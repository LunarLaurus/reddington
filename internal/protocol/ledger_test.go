package protocol

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestLedgerAppendReadAllAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "ledger.jsonl")
	ledger, err := OpenLedger(path)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}
	events := []LedgerEvent{
		{TSUnix: 100, Kind: "claim", ProjectID: "body-harvest", ConfigHash: "abc", JobKey: "job-1", ContributorID: "alice", Detail: "shard 0/4"},
		{TSUnix: 101, Kind: "submit", ProjectID: "body-harvest", ConfigHash: "abc", JobKey: "job-1", ContributorID: "alice", Detail: "12 rows"},
		{TSUnix: 102, Kind: "verify", ProjectID: "body-harvest", ConfigHash: "abc", JobKey: "job-1", ContributorID: "trusted", Detail: "match"},
	}
	for _, ev := range events {
		if err := ledger.Append(ev); err != nil {
			t.Fatalf("Append(%s): %v", ev.Kind, err)
		}
	}
	got, err := ledger.ReadAll()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !reflect.DeepEqual(got, events) {
		t.Fatalf("ReadAll = %#v, want %#v", got, events)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read ledger file: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != len(events) {
		t.Fatalf("ledger has %d lines, want %d", len(lines), len(events))
	}
	for i, line := range lines {
		if strings.ContainsAny(line, "\r\n") {
			t.Fatalf("line %d contains a raw newline", i)
		}
		if _, err := CanonicalJSON(events[i]); err != nil {
			t.Fatalf("event %d is not serialisable: %v", i, err)
		}
		if !strings.HasPrefix(line, `{"`) {
			t.Fatalf("line %d is not a JSON object: %q", i, line)
		}
	}

	reopened, err := OpenLedger(path)
	if err != nil {
		t.Fatalf("reopen OpenLedger: %v", err)
	}
	got, err = reopened.ReadAll()
	if err != nil {
		t.Fatalf("reopen ReadAll: %v", err)
	}
	if !reflect.DeepEqual(got, events) {
		t.Fatalf("reopened ledger = %#v, want %#v", got, events)
	}
}

func TestLedgerReadAllReturnsCopy(t *testing.T) {
	ledger, err := OpenLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}
	if err := ledger.Append(LedgerEvent{TSUnix: 1, Kind: "claim", Detail: "original"}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	first, err := ledger.ReadAll()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	first[0].Detail = "mutated"
	second, err := ledger.ReadAll()
	if err != nil {
		t.Fatalf("second ReadAll: %v", err)
	}
	if second[0].Detail != "original" {
		t.Fatal("ReadAll returned a mutable alias of internal ledger state")
	}
}

func TestLedgerRejectsMalformedLines(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"invalid json", "{\"ts_unix\":1}\n{not json}\n"},
		{"blank line", "{\"ts_unix\":1}\n\n"},
		{"null line", "null\n"},
		{"array line", "[]\n"},
		{"unknown field", "{\"ts_unix\":1,\"unexpected\":true}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ledger.jsonl")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatalf("seed ledger: %v", err)
			}
			ledger, err := OpenLedger(path)
			if err == nil {
				_, readErr := ledger.ReadAll()
				if readErr == nil {
					t.Fatal("malformed ledger line was accepted")
				}
				return
			}
			if !strings.Contains(err.Error(), "ledger") {
				t.Fatalf("error %q does not describe the ledger failure", err)
			}
		})
	}
}

func TestLedgerConcurrentAppend(t *testing.T) {
	ledger, err := OpenLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}
	const writers, perWriter = 12, 10
	var wg sync.WaitGroup
	errCh := make(chan error, writers*perWriter)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < perWriter; j++ {
				errCh <- ledger.Append(LedgerEvent{
					TSUnix: int64(j), Kind: "submit", Detail: "worker",
					ContributorID: string(rune('a' + id)),
				})
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent Append: %v", err)
		}
	}
	got, err := ledger.ReadAll()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if len(got) != writers*perWriter {
		t.Fatalf("ledger has %d events, want %d", len(got), writers*perWriter)
	}
}
