// Command reddington-release makes release signing keys, signs release files, signs root statements (key change,
// revocation, unblock) and verifies either the way a client would. It downloads and installs nothing. See
// docs/release-signing.md.
//
//	reddington-release keygen --private-key <file> --public-key <file>
//	reddington-release sign --key <file> --draft <file> --out <file>
//	reddington-release verify --file <file> --root-key <file> [--release-key <file>] [options]
//	reddington-release root-sign --root-key <file> --type <type> --sequence <n> [--new-key|--key-id|--version] --out <file>
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"reddington/internal/cliargs"
	"reddington/internal/platform"
	"reddington/internal/releasesign"
	"reddington/internal/settings"
)

const usage = `usage: reddington-release <command> [flags]

commands:
  keygen     write a new key pair to two new owner-only files; the private key is never printed
  sign       sign a release file with the release key
  verify     verify a release file or a root-signed statement against the keys and sequences given
  root-sign  sign a key change, revocation or unblock with the root key

Run reddington-release <command> -h for its flags.`

// checkOutputFile reads back a written file's protection (platform.CheckOwnerOnly). Tests replace it to run the
// failure path on every OS.
var checkOutputFile = platform.CheckOwnerOnly

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run dispatches one subcommand and returns the exit code: 0 done, 1 refused or failed, 2 a usage error.
func run(args []string, stdout, stderr io.Writer) int {
	if cliargs.Handle(args, helpTable(), stdout) {
		return 0
	}
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	commands := map[string]func([]string, io.Writer, io.Writer) int{
		"keygen":    runKeygen,
		"sign":      runSign,
		"verify":    runVerify,
		"root-sign": runRootSign,
	}
	command, ok := commands[args[0]]
	if !ok {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	return command(args[1:], stdout, stderr)
}

// parse binds a subcommand's flags, parses args and refuses positional arguments.
func parse(name string, args []string, stderr io.Writer, bind func(*settings.Set)) bool {
	fs := flag.NewFlagSet("reddington-release "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	set := settings.New(fs, settings.ProcessEnv)
	bind(set)
	if err := set.Parse(args); err != nil {
		return false
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(stderr, "%s: unexpected positional arguments\n", name)
		return false
	}
	return true
}

// required is one flag that must be given: its name and its value.
type required struct{ flag, value string }

// require reports the first required flag left empty.
func require(name string, stderr io.Writer, flags ...required) bool {
	for _, f := range flags {
		if f.value == "" {
			_, _ = fmt.Fprintf(stderr, "%s: --%s is required\n", name, f.flag)
			return false
		}
	}
	return true
}

func runKeygen(args []string, stdout, stderr io.Writer) int {
	var privPath, pubPath string
	if !parse("keygen", args, stderr, func(set *settings.Set) {
		set.StringVar(&privPath, settings.ReleaseKeygenPrivateKey)
		set.StringVar(&pubPath, settings.ReleaseKeygenPublicKey)
	}) || !require("keygen", stderr, required{"private-key", privPath}, required{"public-key", pubPath}) {
		return 2
	}
	if filepath.Clean(privPath) == filepath.Clean(pubPath) {
		_, _ = fmt.Fprintln(stderr, "keygen: --private-key and --public-key must be different files")
		return 2
	}
	seed, pub, err := releasesign.GenerateKey()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "keygen:", err)
		return 1
	}
	// The public key file is written first: if it cannot be, no private key is left behind with no public half.
	if err := writeNew(pubPath, []byte(releasesign.EncodePublicKey(pub)+"\n")); err != nil {
		_, _ = fmt.Fprintln(stderr, "keygen:", err)
		return 1
	}
	if err := writeNew(privPath, []byte(seed+"\n")); err != nil {
		_ = os.Remove(pubPath)
		_, _ = fmt.Fprintln(stderr, "keygen:", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "public_key: %s\nkey_id: %s\n", releasesign.EncodePublicKey(pub), releasesign.KeyID(pub))
	return 0
}

func runSign(args []string, stdout, stderr io.Writer) int {
	var keyPath, draftPath, outPath string
	if !parse("sign", args, stderr, func(set *settings.Set) {
		set.StringVar(&keyPath, settings.ReleaseSignKey)
		set.StringVar(&draftPath, settings.ReleaseSignDraft)
		set.StringVar(&outPath, settings.ReleaseSignOut)
	}) || !require("sign", stderr, required{"key", keyPath}, required{"draft", draftPath}, required{"out", outPath}) {
		return 2
	}
	priv, pub, err := readPrivateKey(keyPath)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "sign:", err)
		return 1
	}
	raw, err := readSmall(draftPath)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "sign:", err)
		return 1
	}
	if isToolsDraft(raw) {
		return signTools(priv, pub, raw, outPath, stdout, stderr)
	}
	var draft releasesign.Release
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&draft); err != nil {
		_, _ = fmt.Fprintln(stderr, "sign: the draft is not a release:", err)
		return 1
	}
	r, err := releasesign.PrepareRelease(draft, pub)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "sign:", err)
		return 1
	}
	data, sig, err := releasesign.SignRelease(priv, r)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "sign:", err)
		return 1
	}
	if err := writePair(outPath, data, sig); err != nil {
		_, _ = fmt.Fprintln(stderr, "sign:", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "release: %s\nsignature: %s\nversion: %s\nchannel: %s\nsequence: %d\nkey_id: %s\n",
		outPath, outPath+".sig", r.Version, r.Channel, r.Sequence, r.KeyID)
	return 0
}

// verifyOptions are the flags of verify.
type verifyOptions struct {
	file, signature, rootKey, releaseKey, installed string
	releaseSequence, rootSequence                   int
	preReleases                                     bool
	zips, binaries                                  []string
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	var o verifyOptions
	if !parse("verify", args, stderr, func(set *settings.Set) {
		set.StringVar(&o.file, settings.ReleaseVerifyFile)
		set.StringVar(&o.signature, settings.ReleaseVerifySignature)
		set.StringVar(&o.rootKey, settings.ReleaseVerifyRootKey)
		set.StringVar(&o.releaseKey, settings.ReleaseVerifyReleaseKey)
		set.StringVar(&o.installed, settings.ReleaseVerifyInstalled)
		set.IntVar(&o.releaseSequence, settings.ReleaseVerifyReleaseSequence)
		set.IntVar(&o.rootSequence, settings.ReleaseVerifyRootSequence)
		set.BoolVar(&o.preReleases, settings.ReleaseVerifyPreReleases)
		set.ListVar(&o.zips, settings.ReleaseVerifyZip)
		set.ListVar(&o.binaries, settings.ReleaseVerifyBinary)
	}) || !require("verify", stderr, required{"file", o.file}) {
		return 2
	}
	if o.releaseSequence < 0 || o.rootSequence < 0 {
		_, _ = fmt.Fprintln(stderr, "verify: a sequence cannot be negative")
		return 2
	}
	if o.signature == "" {
		o.signature = o.file + ".sig"
	}
	state, err := o.state()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "verify:", err)
		return 1
	}
	data, err := readSmall(o.file)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "verify:", err)
		return 1
	}
	sigFile, err := readSmall(o.signature)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "verify:", err)
		return 1
	}
	sig, err := releasesign.ParseSignature(sigFile)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "verify:", err)
		return 1
	}
	var head struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(data, &head) // a file that is not JSON is refused by the strict parsers below
	if head.Type == releasesign.TypeToolsRelease {
		// The release key alone is enough for a tools release; the root key joins with the auto-update chain.
		return verifyTools(state, data, sig, o.binaries, stdout, stderr)
	}
	if !require("verify", stderr, required{"root-key", o.rootKey}) {
		return 2
	}
	if head.Type != releasesign.TypeRelease {
		return verifyStatement(state, data, sig, stdout, stderr)
	}
	if len(state.ReleaseKey) == 0 {
		_, _ = fmt.Fprintln(stderr, "verify: --release-key is required for a release file")
		return 2
	}
	r, err := releasesign.Verify(state, releasesign.BlockList{}, data, sig)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "verify:", err)
		return 1
	}
	// The report is held back until every check, the zips included, has passed: "accepted" is never printed for a
	// release that is then refused.
	var report bytes.Buffer
	_, _ = fmt.Fprintf(&report, "accepted: release %s (%s), sequence %d, key_id %s\n", r.Version, r.Channel, r.Sequence,
		r.KeyID)
	for _, path := range o.zips {
		sum, err := sha256File(path)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "verify:", err)
			return 1
		}
		if err := releasesign.CheckClientZip(r, filepath.Base(path), sum); err != nil {
			_, _ = fmt.Fprintln(stderr, "verify:", err)
			return 1
		}
		_, _ = fmt.Fprintf(&report, "zip ok: %s\n", filepath.Base(path))
	}
	_, _ = stdout.Write(report.Bytes())
	return 0
}

// state builds the trusted state the flags describe.
func (o verifyOptions) state() (releasesign.State, error) {
	var root ed25519.PublicKey // empty when only the release key is given, which is enough for a tools release
	if o.rootKey != "" {
		var err error
		if root, err = readPublicKey(o.rootKey); err != nil {
			return releasesign.State{}, err
		}
	}
	installed, err := releasesign.ParseVersion(o.installed)
	if err != nil {
		return releasesign.State{}, fmt.Errorf("--installed: %w", err)
	}
	state := releasesign.State{
		RootKey:         root,
		RootSequence:    uint64(o.rootSequence),    //nolint:gosec // G115: checked to be non-negative
		ReleaseSequence: uint64(o.releaseSequence), //nolint:gosec // G115: checked to be non-negative
		Installed:       installed,
		PreReleases:     o.preReleases,
	}
	if o.releaseKey != "" {
		if state.ReleaseKey, err = readPublicKey(o.releaseKey); err != nil {
			return releasesign.State{}, err
		}
	}
	return state, nil
}

// verifyStatement applies a root-signed statement to state and reports the result.
func verifyStatement(state releasesign.State, data, sig []byte, stdout, stderr io.Writer) int {
	_, s, err := releasesign.ApplyStatement(state, data, sig)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "verify:", err)
		return 1
	}
	target := s.KeyID + s.Version
	if s.Type == releasesign.TypeKeyChange {
		pub, err := releasesign.ParsePublicKey(s.Key)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "verify:", err)
			return 1
		}
		target = releasesign.KeyID(pub)
	}
	_, _ = fmt.Fprintf(stdout, "accepted: %s, sequence %d, %s\n", s.Type, s.Sequence, target)
	return 0
}

// statementTypes maps the --type words of root-sign to statement types.
var statementTypes = map[string]string{
	"key-change": releasesign.TypeKeyChange,
	"revoke":     releasesign.TypeRevoke,
	"unblock":    releasesign.TypeUnblock,
}

func runRootSign(args []string, stdout, stderr io.Writer) int {
	var keyPath, kind, newKeyPath, keyID, version, outPath string
	var sequence int
	if !parse("root-sign", args, stderr, func(set *settings.Set) {
		set.StringVar(&keyPath, settings.ReleaseRootSignKey)
		set.StringVar(&kind, settings.ReleaseRootSignType)
		set.IntVar(&sequence, settings.ReleaseRootSignSequence)
		set.StringVar(&newKeyPath, settings.ReleaseRootSignNewKey)
		set.StringVar(&keyID, settings.ReleaseRootSignKeyID)
		set.StringVar(&version, settings.ReleaseRootSignVersion)
		set.StringVar(&outPath, settings.ReleaseRootSignOut)
	}) || !require("root-sign", stderr, required{"root-key", keyPath}, required{"type", kind}, required{"out", outPath}) {
		return 2
	}
	typ, ok := statementTypes[kind]
	if !ok {
		_, _ = fmt.Fprintln(stderr, "root-sign: --type must be key-change, revoke or unblock")
		return 2
	}
	if sequence <= 0 {
		_, _ = fmt.Fprintln(stderr, "root-sign: --sequence must be above 0")
		return 2
	}
	seq := uint64(sequence) //nolint:gosec // G115: checked to be positive
	s := releasesign.Statement{Type: typ, Sequence: seq, KeyID: keyID, Version: version}
	if newKeyPath != "" {
		pub, err := readPublicKey(newKeyPath)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "root-sign:", err)
			return 1
		}
		s.Key = releasesign.EncodePublicKey(pub)
	}
	root, _, err := readPrivateKey(keyPath)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "root-sign:", err)
		return 1
	}
	data, sig, err := releasesign.SignStatement(root, s)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "root-sign:", err)
		return 1
	}
	if err := writePair(outPath, data, sig); err != nil {
		_, _ = fmt.Fprintln(stderr, "root-sign:", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "statement: %s\nsignature: %s\ntype: %s\nsequence: %d\n", outPath, outPath+".sig", s.Type,
		s.Sequence)
	return 0
}

// readSmall reads a file of at most releasesign.MaxDocumentSize bytes.
func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator names the file
	if err != nil {
		return nil, fmt.Errorf("cannot open %s", path)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, releasesign.MaxDocumentSize+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read %s", path)
	}
	if len(data) > releasesign.MaxDocumentSize {
		return nil, fmt.Errorf("%s is larger than 64 KiB", path)
	}
	return data, nil
}

// readPublicKey reads a public key file.
func readPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := readSmall(path)
	if err != nil {
		return nil, err
	}
	pub, err := releasesign.ParsePublicKey(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return pub, nil
}

// readPrivateKey reads a private key file and returns the key and its public half. Neither the file's contents nor any
// part of the key appears in an error.
func readPrivateKey(path string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	data, err := readSmall(path)
	if err != nil {
		return nil, nil, err
	}
	priv, err := releasesign.ParseSeed(string(data))
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	pub, err := releasesign.PublicOf(priv)
	if err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}

// sha256File hashes a file.
func sha256File(path string) ([sha256.Size]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator names the file
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("cannot open %s", path)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("cannot read %s", path)
	}
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// writePair writes a document to path and its detached signature to path plus .sig, both as new files. If the
// signature cannot be written, the document is removed again.
func writePair(path string, data, sig []byte) error {
	if err := writeNew(path, data); err != nil {
		return err
	}
	if err := writeNew(path+".sig", releasesign.EncodeSignature(sig)); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// writeNew creates path so that only the current user can open it (mode 0600, or on Windows a protected DACL for the
// current user alone, set in the create call; see platform.CreateOwnerOnly) and writes data to it. It refuses when path
// already exists. After writing it reads the protection back once more; a file it could not finish writing, or that is
// not owner-only, is removed.
func writeNew(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("cannot create the directory of %s", path)
	}
	f, err := platform.CreateOwnerOnly(path)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists; an existing file is never replaced", path)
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
	if err := checkOutputFile(path); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("removed %s, because it is not owner-only: %w", path, err)
	}
	return nil
}
