package assets

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"reddington/internal/platform"
)

// Limits that bound what an unpack may write. They stop an archive that
// expands far beyond its size (a "zip bomb") from filling the disk. The numbers
// are far above a real compiler tree: a full CD install is a few hundred MB.
const (
	// DefaultMaxUnpackedBytes caps the bytes written by one unpack (1 GiB).
	DefaultMaxUnpackedBytes int64 = 1 << 30
	// DefaultMaxUnpackedFiles caps the files written by one unpack.
	DefaultMaxUnpackedFiles = 50000
	// DefaultMaxArchiveEntries caps the entries looked at, kept or not.
	DefaultMaxArchiveEntries = 200000
	// maxUnpackStrip caps unpack_strip.
	maxUnpackStrip = 16
	// maxScanFactor caps the decompressed bytes read from a tar.gz, kept or
	// not, as a multiple of the byte limit.
	maxScanFactor = 4
	// unpackTempPrefix starts the name of a directory an unpack is being built in.
	unpackTempPrefix = ".reddington-unpack-"
	// unpackStampPrefix starts the name of the file that records a finished unpack.
	unpackStampPrefix = "."
	// unpackStampSuffix ends that name.
	unpackStampSuffix = ".unpacked"
)

// UnpackLimits bounds one unpack. A zero field takes its Default value.
type UnpackLimits struct {
	MaxBytes   int64
	MaxFiles   int
	MaxEntries int
}

func (l UnpackLimits) withDefaults() UnpackLimits {
	if l.MaxBytes <= 0 {
		l.MaxBytes = DefaultMaxUnpackedBytes
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = DefaultMaxUnpackedFiles
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = DefaultMaxArchiveEntries
	}
	return l
}

// UnpackedDir returns where an asset's unpacked tree lives. It sits beside the
// downloaded file, in "<config hash>/unpacked/<asset name>".
func UnpackedDir(app, projectID, configHash, assetName string) (string, error) {
	file, err := platform.AssetDir(app, projectID, configHash, assetName)
	if err != nil {
		return "", err
	}
	return unpackedPath(file, assetName), nil
}

func unpackedPath(assetFile, name string) string {
	return filepath.Join(filepath.Dir(assetFile), unpackedDirName, name)
}

func stampPath(assetFile, name string) string {
	return filepath.Join(filepath.Dir(assetFile), unpackedDirName, unpackStampPrefix+name+unpackStampSuffix)
}

// wantsUnpack reports whether the manifest asks for an unpack.
func wantsUnpack(m AssetManifest) bool {
	return m.Unpack != "" && m.Unpack != UnpackNone
}

// unpackFingerprint identifies the inputs of an unpack: the verified archive
// and the rules. When it matches the stamp on disk the tree is current.
func unpackFingerprint(m AssetManifest) string {
	var b strings.Builder
	b.WriteString(m.SHA256 + "\n" + m.Unpack + "\n")
	if m.Rule != nil {
		b.WriteString(strconv.Itoa(m.Rule.Strip) + "\n")
		for _, p := range m.Rule.Include {
			b.WriteString(p + "\n")
		}
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// unpackCurrent reports whether the unpacked tree exists and was made from the
// same archive and rules.
func unpackCurrent(assetFile string, m AssetManifest) bool {
	got, err := os.ReadFile(stampPath(assetFile, m.Name))
	if err != nil || string(got) != unpackFingerprint(m) {
		return false
	}
	info, err := os.Stat(unpackedPath(assetFile, m.Name))
	return err == nil && info.IsDir()
}

// ensureUnpacked builds the unpacked tree from the verified archive at
// assetFile unless a current one is already there. The tree is built in a
// temporary directory and renamed into place, so a failure or an interruption
// leaves either the previous tree or nothing, never half of one.
func ensureUnpacked(ctx context.Context, assetFile string, m AssetManifest, limits UnpackLimits) error {
	if !wantsUnpack(m) || unpackCurrent(assetFile, m) {
		return nil
	}
	limits = limits.withDefaults()
	final := unpackedPath(assetFile, m.Name)
	parent := filepath.Dir(final)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return fmt.Errorf("unpack %s: %w", m.Name, err)
	}
	tmp, err := os.MkdirTemp(parent, unpackTempPrefix+"*")
	if err != nil {
		return fmt.Errorf("unpack %s: %w", m.Name, err)
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	if err := extractArchive(ctx, m, assetFile, tmp, limits); err != nil {
		return fmt.Errorf("unpack %s (%s): %w", m.Name, m.Unpack, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	// A directory cannot be renamed over another one on every platform, so the
	// old tree and its stamp go first. A crash after this point leaves no stamp,
	// and the next install simply unpacks again.
	_ = os.Remove(stampPath(assetFile, m.Name))
	old := tmp + ".old"
	if _, err := os.Lstat(final); err == nil {
		if err := os.Rename(final, old); err != nil {
			return fmt.Errorf("unpack %s: set the previous tree aside: %w", m.Name, err)
		}
		defer func() { _ = os.RemoveAll(old) }()
	}
	if err := os.Rename(tmp, final); err != nil {
		return fmt.Errorf("unpack %s: move the finished tree into place: %w", m.Name, err)
	}
	if err := platform.WriteFileAtomic(stampPath(assetFile, m.Name), []byte(unpackFingerprint(m)), 0o644); err != nil {
		return fmt.Errorf("unpack %s: record the finished tree: %w", m.Name, err)
	}
	return nil
}

// extractArchive writes the selected entries of the archive into dest.
func extractArchive(ctx context.Context, m AssetManifest, archivePath, dest string, limits UnpackLimits) error {
	sel := selector{}
	if m.Rule != nil {
		sel = newSelector(m.Rule)
	}
	sk := &sink{root: dest, limits: limits}
	switch m.Unpack {
	case UnpackZip:
		return extractZip(ctx, archivePath, sel, sk)
	case UnpackTarGz:
		return extractTarGz(ctx, archivePath, sel, sk)
	case UnpackISO9660:
		return extractISO(ctx, archivePath, sel, sk)
	}
	return fmt.Errorf("unknown unpack kind %q", m.Unpack)
}

// selector applies unpack_strip and then unpack_include to entry paths.
type selector struct {
	strip   int
	include [][]string
}

func newSelector(rule *UnpackRule) selector {
	s := selector{strip: rule.Strip}
	for _, p := range rule.Include {
		s.include = append(s.include, strings.Split(p, "/"))
	}
	return s
}

// apply returns the path inside the unpacked tree, and whether to keep the entry.
func (s selector) apply(parts []string) ([]string, bool) {
	if len(parts) <= s.strip {
		return nil, false
	}
	rel := parts[s.strip:]
	if len(s.include) == 0 {
		return rel, true
	}
	for _, p := range s.include {
		if hasPrefixFold(rel, p) {
			return rel, true
		}
	}
	return nil, false
}

// mayContain reports whether a directory could hold a kept entry, so a walk can
// skip the rest. Directories not yet past the strip depth always may.
func (s selector) mayContain(parts []string) bool {
	if len(s.include) == 0 || len(parts) <= s.strip {
		return true
	}
	rel := parts[s.strip:]
	for _, p := range s.include {
		if hasPrefixFold(rel, p) || hasPrefixFold(p, rel) {
			return true
		}
	}
	return false
}

// hasPrefixFold matches whole components, ignoring case: the archives this is
// for were made on Windows, where "BC45" and "bc45" are one folder.
func hasPrefixFold(path, prefix []string) bool {
	if len(path) < len(prefix) {
		return false
	}
	for i, p := range prefix {
		if !strings.EqualFold(path[i], p) {
			return false
		}
	}
	return true
}

// cleanIncludePrefix normalises a manifest include prefix. Backslashes are
// accepted here (a person typing a CD path) and become slashes.
func cleanIncludePrefix(raw string) (string, error) {
	parts, err := splitEntryPath(strings.ReplaceAll(raw, "\\", "/"))
	if err != nil {
		return "", err
	}
	if len(parts) == 0 {
		return "", fmt.Errorf("the prefix is empty")
	}
	return strings.Join(parts, "/"), nil
}

// splitEntryPath validates an archive entry name and returns its components.
// "." components and empty components (a leading "./", a trailing "/") are
// dropped. Absolute paths, "..", backslashes, colons and control characters are
// rejected, so a name that is fine on one platform cannot mean something else
// on another.
func splitEntryPath(name string) ([]string, error) {
	if strings.HasPrefix(name, "/") {
		return nil, fmt.Errorf("absolute path %q", name)
	}
	if strings.ContainsAny(name, "\\:") {
		return nil, fmt.Errorf("path %q has a backslash or colon", name)
	}
	var out []string
	for _, p := range strings.Split(name, "/") {
		switch p {
		case "", ".":
			continue
		case "..":
			return nil, fmt.Errorf("path %q goes up with \"..\"", name)
		}
		for _, r := range p {
			if r < 0x20 || r == 0x7f {
				return nil, fmt.Errorf("path %q has a control character", name)
			}
		}
		out = append(out, p)
	}
	if len(out) > 0 && !filepath.IsLocal(filepath.Join(out...)) {
		return nil, fmt.Errorf("path %q is not local", name)
	}
	return out, nil
}

// checkWindowsName rejects names Windows cannot create as ordinary files. It
// runs only where it matters, and only for entries that would be written.
func checkWindowsName(parts []string) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	for _, p := range parts {
		if strings.HasSuffix(p, ".") || strings.HasSuffix(p, " ") {
			return fmt.Errorf("%q cannot be created on Windows (trailing dot or space)", p)
		}
		base := strings.ToUpper(p)
		if i := strings.IndexByte(base, '.'); i >= 0 {
			base = base[:i]
		}
		base = strings.TrimRight(base, " ")
		switch base {
		case "CON", "PRN", "AUX", "NUL",
			"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
			"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
			return fmt.Errorf("%q is a reserved device name on Windows", p)
		}
	}
	return nil
}

// sink writes kept entries into the temporary tree and enforces the limits on
// what is actually written, never on what an archive header claims.
type sink struct {
	root    string
	limits  UnpackLimits
	files   int
	entries int
	written int64
}

// seeEntry counts an entry looked at, kept or not.
func (s *sink) seeEntry() error {
	s.entries++
	if s.entries > s.limits.MaxEntries {
		return fmt.Errorf("archive has more than %d entries", s.limits.MaxEntries)
	}
	return nil
}

func (s *sink) path(rel []string) string {
	return filepath.Join(append([]string{s.root}, rel...)...)
}

func (s *sink) addDir(rel []string) error {
	if err := checkWindowsName(rel); err != nil {
		return err
	}
	return os.MkdirAll(s.path(rel), 0o750)
}

// addFile creates the file exclusively, so a second entry with the same name
// (or the same name in another case on a case-insensitive disk) is an error and
// an existing link is never followed.
func (s *sink) addFile(rel []string, r io.Reader, executable bool) error {
	if err := checkWindowsName(rel); err != nil {
		return err
	}
	s.files++
	if s.files > s.limits.MaxFiles {
		return fmt.Errorf("archive holds more than %d files to keep", s.limits.MaxFiles)
	}
	dest := s.path(rel)
	if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
		return err
	}
	perm := os.FileMode(0o644)
	if executable {
		perm = 0o755
	}
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm) //nolint:gosec // G304: dest is built from an entry path that splitEntryPath validated, under a temp directory this unpack owns
	if err != nil {
		return fmt.Errorf("create %s: %w", strings.Join(rel, "/"), err)
	}
	remaining := s.limits.MaxBytes - s.written
	n, copyErr := io.Copy(f, io.LimitReader(r, remaining+1))
	closeErr := f.Close()
	s.written += n
	if n > remaining {
		return fmt.Errorf("unpacked data is over the %d byte limit at %s", s.limits.MaxBytes, strings.Join(rel, "/"))
	}
	if copyErr != nil {
		return fmt.Errorf("write %s: %w", strings.Join(rel, "/"), copyErr)
	}
	return closeErr
}

func extractZip(ctx context.Context, path string, sel selector, sk *sink) error {
	f, err := os.Open(path) //nolint:gosec // G304: the archive is the asset file this installer just verified
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	zr, err := zip.NewReader(f, info.Size())
	if err != nil {
		return fmt.Errorf("read zip: %w", err)
	}
	if len(zr.File) > sk.limits.MaxEntries {
		return fmt.Errorf("archive has %d entries, over the %d limit", len(zr.File), sk.limits.MaxEntries)
	}
	for _, zf := range zr.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		parts, err := splitEntryPath(zf.Name)
		if err != nil {
			return fmt.Errorf("entry %q: %w", zf.Name, err)
		}
		rel, keep := sel.apply(parts)
		if !keep {
			continue
		}
		mode := zf.Mode()
		switch {
		case mode.IsDir():
			err = sk.addDir(rel)
		case mode.IsRegular():
			if sk.limits.MaxBytes < 0 || zf.UncompressedSize64 > uint64(sk.limits.MaxBytes) {
				return fmt.Errorf("entry %q claims %d bytes, over the %d byte limit",
					zf.Name, zf.UncompressedSize64, sk.limits.MaxBytes)
			}
			var rc io.ReadCloser
			if rc, err = zf.Open(); err != nil {
				return fmt.Errorf("entry %q: %w", zf.Name, err)
			}
			err = sk.addFile(rel, rc, mode&0o111 != 0)
			_ = rc.Close()
		default:
			return fmt.Errorf("entry %q is a %s, only files and directories are allowed", zf.Name, describeMode(mode))
		}
		if err != nil {
			return fmt.Errorf("entry %q: %w", zf.Name, err)
		}
	}
	return nil
}

func describeMode(m fs.FileMode) string {
	switch {
	case m&fs.ModeSymlink != 0:
		return "symbolic link"
	case m&fs.ModeDevice != 0, m&fs.ModeCharDevice != 0:
		return "device"
	case m&fs.ModeNamedPipe != 0:
		return "named pipe"
	case m&fs.ModeSocket != 0:
		return "socket"
	}
	return "special file"
}

// scanLimit stops a decompression stream that yields far more than expected.
type scanLimit struct {
	r     io.Reader
	left  int64
	limit int64
}

func (s *scanLimit) Read(p []byte) (int, error) {
	if s.left <= 0 {
		return 0, fmt.Errorf("archive expands to more than %d bytes", s.limit)
	}
	if int64(len(p)) > s.left {
		p = p[:s.left]
	}
	n, err := s.r.Read(p)
	s.left -= int64(n)
	return n, err
}

func extractTarGz(ctx context.Context, path string, sel selector, sk *sink) error {
	f, err := os.Open(path) //nolint:gosec // G304: the archive is the asset file this installer just verified
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("read gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()
	scanCap := sk.limits.MaxBytes * maxScanFactor
	tr := tar.NewReader(&scanLimit{r: gz, left: scanCap, limit: scanCap})
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read tar: %w", err)
		}
		if err := sk.seeEntry(); err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue // forge archives begin with the commit id here
		}
		parts, err := splitEntryPath(hdr.Name)
		if err != nil {
			return fmt.Errorf("entry %q: %w", hdr.Name, err)
		}
		rel, keep := sel.apply(parts)
		if !keep {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			err = sk.addDir(rel)
		case tar.TypeReg:
			if hdr.Size > sk.limits.MaxBytes {
				return fmt.Errorf("entry %q claims %d bytes, over the %d byte limit", hdr.Name, hdr.Size, sk.limits.MaxBytes)
			}
			err = sk.addFile(rel, tr, hdr.FileInfo().Mode()&0o111 != 0)
		default:
			return fmt.Errorf("entry %q has type %q, only files and directories are allowed", hdr.Name, string(hdr.Typeflag))
		}
		if err != nil {
			return fmt.Errorf("entry %q: %w", hdr.Name, err)
		}
	}
}

func extractISO(ctx context.Context, path string, sel selector, sk *sink) error {
	f, err := os.Open(path) //nolint:gosec // G304: the archive is the asset file this installer just verified
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	im, err := OpenISO(f, info.Size())
	if err != nil {
		return err
	}
	return im.Walk(func(e ISOEntry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := sk.seeEntry(); err != nil {
			return err
		}
		parts, err := splitEntryPath(e.Path)
		if err != nil {
			return fmt.Errorf("entry %q: %w", e.Path, err)
		}
		if e.IsDir {
			if !sel.mayContain(parts) {
				return fs.SkipDir
			}
			if rel, keep := sel.apply(parts); keep {
				return sk.addDir(rel)
			}
			return nil
		}
		rel, keep := sel.apply(parts)
		if !keep {
			return nil
		}
		r, err := im.Open(e)
		if err != nil {
			return err
		}
		if err := sk.addFile(rel, r, false); err != nil {
			return fmt.Errorf("entry %q: %w", e.Path, err)
		}
		return nil
	})
}
