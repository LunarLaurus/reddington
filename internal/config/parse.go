package config

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// retiredListPins are the `[work]` keys that pinned the SHA-256 of the lists. The coordinator now serves those digests in its
// signed manifest, at its base commit, so a config that still carries one is refused with a message that says what to do.
var retiredListPins = []string{"functions_sha256", "open_sha256", "symbols_sha256"}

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
			if retired := retiredKeys(strict); len(retired) > 0 {
				return nil, fmt.Errorf("config: %s: the config no longer pins the lists: the coordinator serves the SHA-256 of "+
					"each list at its base commit in the signed manifest, and clients check the lists against it; remove %s",
					strings.Join(retired, ", "), pluralLine(len(retired)))
			}
			return nil, fmt.Errorf("config: decode toml: unknown field: %s", strict.String())
		}
		return nil, fmt.Errorf("config: decode toml: %w", err)
	}
	return &c, nil
}

// retiredKeys names the retired list pins among the unknown keys of a strict decode, as "work.functions_sha256".
func retiredKeys(strict *toml.StrictMissingError) []string {
	var out []string
	for i := range strict.Errors {
		key := strict.Errors[i].Key()
		if len(key) != 2 || key[0] != "work" {
			continue
		}
		for _, name := range retiredListPins {
			if key[1] == name {
				out = append(out, "work."+name)
			}
		}
	}
	return out
}

func pluralLine(n int) string {
	if n == 1 {
		return "that line"
	}
	return "those lines"
}
