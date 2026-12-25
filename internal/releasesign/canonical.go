package releasesign

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"reddington/internal/protocol"
)

const (
	// MaxDocumentSize bounds a release file or a statement before it is parsed.
	MaxDocumentSize = 64 << 10
	// MaxSequence is the highest sequence number: 2^53 - 1, the largest integer every JSON reader holds exactly.
	MaxSequence = 1<<53 - 1
)

// decodeCanonical decodes data into v and accepts it only when data is exactly the canonical encoding of v
// (protocol.CanonicalJSON: object keys sorted, no insignificant white space). The one check refuses unknown fields,
// duplicate keys, field names in another case, a different spelling of a number or string, white space and trailing
// data, so a signed document has exactly one byte form.
func decodeCanonical(data []byte, v any) error {
	if len(data) == 0 || len(data) > MaxDocumentSize {
		return refuse(ReasonMalformed, "document is empty or larger than 64 KiB")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return refuse(ReasonMalformed, "not a JSON object of the expected shape: "+err.Error())
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return refuse(ReasonMalformed, "trailing data after the JSON object")
	}
	canonical, err := protocol.CanonicalJSON(v)
	if err != nil {
		return refuse(ReasonMalformed, "cannot re-encode: "+err.Error())
	}
	if !bytes.Equal(canonical, data) {
		return refuse(ReasonMalformed, "not in canonical form (sorted keys, no white space, no unknown or repeated fields)")
	}
	return nil
}

// checkSequence refuses a sequence number outside 1..MaxSequence.
func checkSequence(seq uint64) error {
	if seq == 0 || seq > MaxSequence {
		return refuse(ReasonMalformed, "sequence must be between 1 and 2^53-1")
	}
	return nil
}
