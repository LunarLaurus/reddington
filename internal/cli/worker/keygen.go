package worker

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"reddington/internal/platform"
	"reddington/internal/settings"
	"reddington/internal/worker"
)

// runKeygen writes a new Ed25519 seed to --seed-file and prints its public key. The seed file is the worker's
// --submission-key-file (or a verifier's seed); the public key is what the server registers as the project's public_key
// or verifier_public_key. The seed is never printed, and an existing file is never replaced: a registered public key
// would stop matching the seed the workers hold.
func runKeygen(args []string, out, errw io.Writer, lookup func(string) string) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(errw)
	set := settings.New(fs, lookup)
	seedFile := set.String(settings.WorkerKeygenSeedFile)
	if err := set.Parse(args); err != nil {
		_, _ = fmt.Fprintln(errw, "keygen:", err)
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(errw, "keygen: unexpected positional arguments")
		return 2
	}
	if *seedFile == "" {
		_, _ = fmt.Fprintln(errw, "keygen: --seed-file is required: the seed is written only to a file, never printed")
		return 2
	}
	seed, pub, err := worker.GenerateSeed()
	if err != nil {
		_, _ = fmt.Fprintln(errw, "keygen:", err)
		return 1
	}
	if err := writeNewSecret(*seedFile, []byte(seed+"\n")); err != nil {
		_, _ = fmt.Fprintln(errw, "keygen:", err)
		return 1
	}
	_, _ = fmt.Fprintln(out, "public_key: "+base64.StdEncoding.EncodeToString(pub))
	return 0
}

// checkSecretFile reads back a written secret file's protection. Tests replace it to run the failure path on every OS.
var checkSecretFile = platform.CheckOwnerOnly

// writeNewSecret creates path so that only the current user can open it (mode 0600, or on Windows a protected DACL
// for the current user alone; see platform.CreateOwnerOnly) and writes data to it. It refuses when path already exists.
// After writing, it reads the protection back once more; a file it could not finish writing, or that is not
// owner-only, is removed.
func writeNewSecret(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("cannot create the directory of %s", path)
	}
	f, err := platform.CreateOwnerOnly(path)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists; an existing seed is never replaced", path)
	}
	if err != nil {
		return fmt.Errorf("cannot create %s owner-only: %w", path, err)
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("cannot write %s", path)
	}
	if err := checkSecretFile(path); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("removed %s, because it is not owner-only: %w", path, err)
	}
	return nil
}
