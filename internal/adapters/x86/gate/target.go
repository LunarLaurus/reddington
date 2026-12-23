package gate

import (
	"fmt"
	"os"
	"path/filepath"

	"reddington/internal/adapters/x86/pe"
)

// readTarget opens the target image and returns it with the function's bytes.
func readTarget(target string, fn Function) (*pe.Image, []byte, error) {
	raw, err := os.ReadFile(target) //nolint:gosec // G304: the target path is the verifier's own argument; the gate reads it by design
	if err != nil {
		return nil, nil, fmt.Errorf("read target: %w", err)
	}
	img, err := pe.Parse(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("target %s: %w", filepath.Base(target), err)
	}
	b, err := img.ReadAt(fn.Address, fn.Size)
	if err != nil {
		return nil, nil, fmt.Errorf("target bytes: %w", err)
	}
	return img, b, nil
}
