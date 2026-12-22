package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// canonicalJSON encodes v as deterministic JSON: every object key sorted (not
// only map keys - struct fields are sorted too), no insignificant whitespace,
// and no HTML escaping of <, > or &. This makes a signature verifiable from
// decoded JSON in any language, not just from the original Go struct.
//
// Numbers are re-emitted as json.Number, preserving their original textual
// form. Values that encoding/json cannot encode (channels, functions, complex
// numbers, non-finite floats, cycles) are rejected.
func canonicalJSON(v any) ([]byte, error) {
	first, err := encodeCompact(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(first))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, fmt.Errorf("protocol: canonical JSON decode failed: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("protocol: canonical JSON input has trailing data: %v", err)
	}
	return encodeCompact(generic)
}

func encodeCompact(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("protocol: canonical JSON encoding failed: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}
