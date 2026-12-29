package prgate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// CheckTarget refuses a target file whose SHA-256 the config does not list.
func CheckTarget(path string, accepted []string) error {
	file, err := os.Open(path) //nolint:gosec // G304: the operator names the target
	if err != nil {
		return fmt.Errorf("prgate: open the target: %w", err)
	}
	defer func() { _ = file.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return fmt.Errorf("prgate: hash the target: %w", err)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	for _, want := range accepted {
		if strings.EqualFold(want, sum) {
			return nil
		}
	}
	return errors.New("prgate: the target's SHA-256 is not in the config's [target] list")
}
