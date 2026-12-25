// Package onboarding proves that a new decomp project is registered by adding
// a config file only - no Reddington source change is required.
package onboarding

import (
	"fmt"

	"reddington/internal/config"
)

// Project is a loaded and validated project declaration.
type Project struct {
	Config     *config.Config
	ConfigHash string `json:"config_hash"`
	// HashVersion is the version of ConfigHash (config.HashVersion).
	HashVersion int `json:"hash_version"`
	// ProjectID is [project] id of the config.
	ProjectID string `json:"project_id"`
}

// LoadProject reads, validates and fingerprints a project config file.
func LoadProject(path string) (*Project, error) {
	c, err := config.Load(path)
	if err != nil {
		return nil, fmt.Errorf("onboarding: %w", err)
	}
	hash, err := config.ConfigHash(c)
	if err != nil {
		return nil, err
	}
	return &Project{Config: c, ConfigHash: hash, HashVersion: config.HashVersion, ProjectID: c.Project.ID}, nil
}
