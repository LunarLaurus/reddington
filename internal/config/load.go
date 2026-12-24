package config

import (
	"fmt"
	"os"
)

// loadConfig reads one config file, parses it strictly and validates it.
func loadConfig(path string) (*Config, error) { return loadConfigWith(path, Options{}) }

// loadConfigWith is loadConfig under opts.
func loadConfigWith(path string, opts Options) (*Config, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the config path is the caller's argument by design
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	c, err := ParseWith(data, opts)
	if err != nil {
		return nil, fmt.Errorf("config: %s: %w", path, err)
	}
	if err := validateConfig(c); err != nil {
		return nil, fmt.Errorf("config: %s: %w", path, err)
	}
	return c, nil
}
