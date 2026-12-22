package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"reddington/internal/platform"
)

const ledgerPerm = 0o600

// Ledger is an append-only JSONL event log. Each Append rewrites the whole
// log through platform.WriteFileAtomic, so a failed write never leaves a
// half-written line behind. The mutex serialises appends within one process.
type Ledger struct {
	path   string
	mu     sync.Mutex
	events []LedgerEvent
}

// OpenLedger opens path, validating every existing line, or creates an empty
// ledger. A malformed existing log is a hard error: the authoritative event
// log is never silently repaired or truncated.
func OpenLedger(path string) (*Ledger, error) {
	if path == "" {
		return nil, errors.New("protocol: ledger path is empty")
	}
	events, err := readLedgerFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := platform.WriteFileAtomic(path, []byte{}, ledgerPerm); err != nil {
			return nil, fmt.Errorf("protocol: create ledger %q: %w", path, err)
		}
		events = []LedgerEvent{}
	} else if err != nil {
		return nil, err
	}
	return &Ledger{path: path, events: events}, nil
}

// Path returns the ledger file path.
func (l *Ledger) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Append adds one event. On any write failure the in-memory log is unchanged.
func (l *Ledger) Append(event LedgerEvent) error {
	if l == nil {
		return errors.New("protocol: append to nil ledger")
	}
	if _, err := canonicalJSON(event); err != nil {
		return fmt.Errorf("protocol: encode ledger event: %w", err)
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	next := make([]LedgerEvent, len(l.events), len(l.events)+1)
	copy(next, l.events)
	next = append(next, event)
	if err := writeLedgerFile(l.path, next); err != nil {
		return fmt.Errorf("protocol: append ledger event: %w", err)
	}
	l.events = next
	return nil
}

// ReadAll returns a defensive copy of the events in append order.
func (l *Ledger) ReadAll() ([]LedgerEvent, error) {
	if l == nil {
		return nil, errors.New("protocol: read from nil ledger")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]LedgerEvent(nil), l.events...), nil
}

func writeLedgerFile(path string, events []LedgerEvent) error {
	var buf bytes.Buffer
	for _, event := range events {
		line, err := canonicalJSON(event)
		if err != nil {
			return fmt.Errorf("encode event: %w", err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	if err := platform.WriteFileAtomic(path, buf.Bytes(), ledgerPerm); err != nil {
		return fmt.Errorf("atomic write of %q: %w", path, err)
	}
	return nil
}

func readLedgerFile(path string) ([]LedgerEvent, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the ledger path is the caller's argument by design
	if err != nil {
		return nil, fmt.Errorf("protocol: read ledger %q: %w", path, err)
	}
	if len(data) == 0 {
		return []LedgerEvent{}, nil
	}
	if !bytes.HasSuffix(data, []byte{'\n'}) {
		return nil, fmt.Errorf("protocol: ledger %q has a line without a trailing newline", path)
	}
	lines := bytes.Split(bytes.TrimSuffix(data, []byte{'\n'}), []byte{'\n'})
	events := make([]LedgerEvent, 0, len(lines))
	for i, line := range lines {
		event, err := decodeLedgerLine(line)
		if err != nil {
			return nil, fmt.Errorf("protocol: ledger %q line %d: %w", path, i+1, err)
		}
		events = append(events, event)
	}
	return events, nil
}

func decodeLedgerLine(line []byte) (LedgerEvent, error) {
	if len(bytes.TrimSpace(line)) == 0 {
		return LedgerEvent{}, errors.New("empty line")
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	var event LedgerEvent
	if err := dec.Decode(&event); err != nil {
		return LedgerEvent{}, fmt.Errorf("invalid ledger event: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return LedgerEvent{}, errors.New("extra JSON value on ledger line")
	}
	canonical, err := canonicalJSON(event)
	if err != nil {
		return LedgerEvent{}, fmt.Errorf("recanonicalise ledger event: %w", err)
	}
	if !bytes.Equal(canonical, line) {
		return LedgerEvent{}, errors.New("ledger event is not canonical JSON")
	}
	return event, nil
}
