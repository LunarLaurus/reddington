package shard

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"

	"reddington/internal/protocol"
)

// maxRowLineBytes bounds one JSONL row so hostile input cannot exhaust memory.
const maxRowLineBytes = 16 << 20

// WriteRows emits one canonical JSON row per line, with a trailing newline.
func WriteRows(w io.Writer, rows []protocol.ResultRow) error {
	if w == nil {
		return errors.New("shard: nil row writer")
	}
	for _, row := range rows {
		line, err := protocol.CanonicalJSON(row)
		if err != nil {
			return fmt.Errorf("shard: encode row %q: %w", row.Key, err)
		}
		line = append(line, '\n')
		n, err := w.Write(line)
		if err != nil {
			return fmt.Errorf("shard: write row %q: %w", row.Key, err)
		}
		if n != len(line) {
			return fmt.Errorf("shard: write row %q: %w", row.Key, io.ErrShortWrite)
		}
	}
	return nil
}

// ReadRows parses JSONL rows. Key order and whitespace are accepted, but it
// fails closed on malformed, blank, non-object, duplicate-key, unknown-field
// or oversized lines and never returns partial rows alongside an error.
func ReadRows(r io.Reader) ([]protocol.ResultRow, error) {
	if r == nil {
		return nil, errors.New("shard: nil row reader")
	}
	br := bufio.NewReader(r)
	rows := make([]protocol.ResultRow, 0)
	lineNo := 0
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > maxRowLineBytes {
			return nil, fmt.Errorf("shard: line %d exceeds %d bytes", lineNo+1, maxRowLineBytes)
		}
		if len(line) > 0 {
			lineNo++
			row, decodeErr := decodeRow(bytes.TrimSuffix(line, []byte{'\n'}))
			if decodeErr != nil {
				return nil, fmt.Errorf("shard: line %d: %w", lineNo, decodeErr)
			}
			rows = append(rows, row)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("shard: read after line %d: %w", lineNo, err)
		}
	}
	return rows, nil
}

func decodeRow(line []byte) (protocol.ResultRow, error) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return protocol.ResultRow{}, errors.New("empty JSONL line")
	}
	if trimmed[0] != '{' {
		return protocol.ResultRow{}, errors.New("result row is not a JSON object")
	}
	if err := rejectDuplicateRowKeys(trimmed); err != nil {
		return protocol.ResultRow{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var row protocol.ResultRow
	if err := dec.Decode(&row); err != nil {
		return protocol.ResultRow{}, fmt.Errorf("invalid result row: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return protocol.ResultRow{}, errors.New("extra JSON value on row line")
	}
	return row, nil
}

// rejectDuplicateRowKeys rejects repeated keys in the top-level JSON object.
// encoding/json silently keeps the last value, which would let two peers
// disagree about a row's key; WriteRows always emits canonical single keys.
func rejectDuplicateRowKeys(line []byte) error {
	keys := make(map[string]struct{})
	depth := 0
	for i := 0; i < len(line); {
		switch line[i] {
		case '{', '[':
			depth++
			i++
		case '}', ']':
			depth--
			i++
		case '"':
			start := i
			i++
			closed := false
			for i < len(line) {
				if line[i] == '\\' {
					i += 2
					continue
				}
				if line[i] == '"' {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return errors.New("unterminated JSON string in result row")
			}
			if depth != 1 {
				continue
			}
			j := start - 1
			for j >= 0 && (line[j] == ' ' || line[j] == '\t' || line[j] == '\n' || line[j] == '\r') {
				j--
			}
			if j < 0 || (line[j] != '{' && line[j] != ',') {
				continue // a string value, not a key
			}
			key := string(line[start+1 : i-1])
			if _, duplicate := keys[key]; duplicate {
				return fmt.Errorf("duplicate JSON key %q in result row", key)
			}
			keys[key] = struct{}{}
		default:
			i++
		}
	}
	return nil
}

// MergeRows combines shard results into one sorted list. It fails closed on
// an empty input, a nil/empty shard, or a key claimed by more than one row.
func MergeRows(shards [][]protocol.ResultRow) ([]protocol.ResultRow, error) {
	if len(shards) == 0 {
		return nil, errors.New("shard: merge requires at least one shard")
	}
	seen := make(map[string]int, 0)
	merged := make([]protocol.ResultRow, 0)
	for i, rows := range shards {
		if len(rows) == 0 {
			return nil, fmt.Errorf("shard: merge shard %d is nil or empty", i)
		}
		for _, row := range rows {
			if first, duplicate := seen[row.Key]; duplicate {
				return nil, fmt.Errorf("shard: merge duplicate key %q in shards %d and %d", row.Key, first, i)
			}
			seen[row.Key] = i
			merged = append(merged, row)
		}
	}
	sort.Slice(merged, func(i, j int) bool { return merged[i].Key < merged[j].Key })
	return merged, nil
}
