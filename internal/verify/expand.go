package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
)

// placeholderNames are the only placeholders ExpandCommand fills. Anything else in braces is left exactly as
// written, so a build command such as `make -j{n}` is not touched here.
var placeholderNames = []string{"function", "target", "compiler_dir", "symbols", "symbols_sha256", "functions", "functions_sha256", "runner"}

// placeholders returns the values this input supplies, keyed by placeholder name. An empty value means
// "not supplied".
func (in Input) placeholders() map[string]string {
	return map[string]string{
		"function":       in.Function,
		"target":         in.Target,
		"compiler_dir":   in.CompilerDir,
		"symbols":        in.Symbols,
		"symbols_sha256": in.SymbolsSHA256,
		"functions":      in.Functions,

		"functions_sha256": in.FunctionsSHA256,
		"runner":           in.Runner,
	}
}

// ExpandCommand fills `{function}`, `{target}`, `{compiler_dir}`, `{symbols}`, `{symbols_sha256}`, `{functions}`, `{functions_sha256}` and
// `{runner}` in a pinned command.
//
// The command is later split on whitespace and run without a shell, so each value must be one argument and
// must not be able to pose as a switch or as another placeholder. A value is refused when it holds whitespace,
// a control character or a brace, or starts with `-`. A placeholder that appears in the command with no value
// supplied is an error, never an empty string, so a typo cannot silently drop an argument.
func ExpandCommand(command string, values map[string]string) (string, error) {
	out := command
	for _, name := range placeholderNames {
		token := "{" + name + "}"
		if !strings.Contains(out, token) {
			continue
		}
		value := values[name]
		if value == "" {
			return "", fmt.Errorf("verify: the command uses %s but no value was supplied", token)
		}
		if err := checkPlaceholderValue(name, value); err != nil {
			return "", err
		}
		out = strings.ReplaceAll(out, token, value)
	}
	return out, nil
}

func checkPlaceholderValue(name, value string) error {
	if strings.HasPrefix(value, "-") {
		return fmt.Errorf("verify: the value for {%s} starts with '-' and could pose as a switch", name)
	}
	for _, r := range value {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("verify: the value for {%s} holds whitespace or a control character", name)
		}
		if r == '{' || r == '}' {
			return fmt.Errorf("verify: the value for {%s} holds a brace and could pose as a placeholder", name)
		}
	}
	return nil
}

// checkTargetPin refuses a target file that is not one the config pins. It does nothing when no target or no pin is set.
func checkTargetPin(in Input) error {
	if in.Target == "" || len(in.TargetSHA256) == 0 {
		return nil
	}
	file, err := os.Open(in.Target) //nolint:gosec // G304: the verifier names the target it was configured with
	if err != nil {
		return fmt.Errorf("verify: open the target executable: %w", err)
	}
	defer func() { _ = file.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return fmt.Errorf("verify: hash the target executable: %w", err)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	for _, want := range in.TargetSHA256 {
		if strings.EqualFold(want, sum) {
			return nil
		}
	}
	return fmt.Errorf("verify: the target executable has SHA-256 %s, which is not in the config's [target] sha256 list", sum)
}
