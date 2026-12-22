package verify

import (
	"fmt"

	"reddington/internal/config"
)

// InputFromConfig builds an authoritative verification input from a validated
// project config. The declared compiler directory hash and match gate are used
// verbatim; no project-specific behaviour lives in this package.
func InputFromConfig(
	c *config.Config,
	jobKey, rowKey, baseDir, toolchainDir string,
	patch map[string][]byte,
	contributorMatch bool,
) (Input, error) {
	if c == nil {
		return Input{}, fmt.Errorf("verify: nil config")
	}
	if err := config.Validate(c); err != nil {
		return Input{}, fmt.Errorf("verify: %w", err)
	}
	configHash, err := config.ConfigHash(c)
	if err != nil {
		return Input{}, err
	}
	return Input{
		ProjectID:        c.Project.ID,
		ConfigHash:       configHash,
		JobKey:           jobKey,
		RowKey:           rowKey,
		BaseDir:          baseDir,
		Patch:            patch,
		VerifyCommand:    c.Build.VerifyCommand,
		ToolchainDir:     toolchainDir,
		ToolchainSHA256:  c.Toolchain.CompilerDirSHA256,
		ContributorMatch: contributorMatch,
	}, nil
}
