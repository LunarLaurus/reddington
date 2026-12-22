package config

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/pelletier/go-toml/v2"
)

// parseConfig decodes strict TOML into Config. Unknown keys, duplicate keys and
// type mismatches are errors. Validation is a separate step so that a caller can
// distinguish a malformed document from a well-formed but disallowed one.
func parseConfig(data []byte) (*Config, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("config: decode toml: empty document")
	}
	var c Config
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		var strict *toml.StrictMissingError
		if errors.As(err, &strict) {
			return nil, fmt.Errorf("config: decode toml: unknown field: %s", strict.String())
		}
		return nil, fmt.Errorf("config: decode toml: %w", err)
	}
	return &c, nil
}
