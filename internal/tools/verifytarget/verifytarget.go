// Package verifytarget tells whether an executable is the one a project targets, as recorded in its target.json.
package verifytarget

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// facts are the figures of an executable that target.json records. A field of the record that is absent stays nil.
type facts struct {
	Size      *int    `json:"size"`
	SHA256    *string `json:"sha256"`
	ImageBase *string `json:"image_base"`
	Sections  *int    `json:"sections"`
}

// read returns the figures of a 32-bit x86 PE image.
func read(data []byte) (facts, error) {
	if len(data) < 0x40 || string(data[:2]) != "MZ" {
		return facts{}, errors.New("no MZ header")
	}
	pe := int64(binary.LittleEndian.Uint32(data[0x3C:]))
	if pe+4 > int64(len(data)) || string(data[pe:pe+4]) != "PE\x00\x00" {
		return facts{}, errors.New("no PE header (a 16-bit Windows 3.1 exe is NE, which is not this target)")
	}
	// The machine, the section count and the image base all lie in the first 56 bytes from the signature.
	if pe+56 > int64(len(data)) {
		return facts{}, errors.New("the PE header is cut short")
	}
	if binary.LittleEndian.Uint16(data[pe+4:]) != 0x14C {
		return facts{}, errors.New("not 32-bit x86")
	}
	sum := sha256.Sum256(data)
	size, hash := len(data), hex.EncodeToString(sum[:])
	base := fmt.Sprintf("0x%x", binary.LittleEndian.Uint32(data[pe+52:]))
	sections := int(binary.LittleEndian.Uint16(data[pe+6:]))
	return facts{&size, &hash, &base, &sections}, nil
}

// Run compares the executable at path with root/target.json and returns the exit code: 0 when size, SHA-256, image base
// and section count all agree, 1 when one differs or the file is not such an executable, 2 when the record is unusable.
func Run(root, path string, stdout, stderr io.Writer) int {
	raw, err := os.ReadFile(filepath.Join(root, "target.json")) //nolint:gosec // G304: the project's own file
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "verify-target: %v\n", err)
		return 2
	}
	var want facts
	if err := json.Unmarshal(raw, &want); err != nil {
		_, _ = fmt.Fprintf(stderr, "verify-target: target.json: %v\n", err)
		return 2
	}
	if want.Size == nil || want.SHA256 == nil || want.ImageBase == nil || want.Sections == nil {
		_, _ = fmt.Fprintln(stderr, "verify-target: target.json needs size, sha256, image_base and sections")
		return 2
	}
	data, err := os.ReadFile(path) //nolint:gosec // G304: the executable the person named
	var got facts
	if err == nil {
		got, err = read(data)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "FAIL %s: %v\n", path, err)
		return 1
	}
	agree := true
	line := func(name string, got, want any) {
		if got == want {
			_, _ = fmt.Fprintf(stdout, "%-5s %-10s %v\n", "ok", name, got)
			return
		}
		agree = false
		_, _ = fmt.Fprintf(stdout, "%-5s %-10s %v  (target.json: %v)\n", "FAIL", name, got, want)
	}
	line("size", *got.Size, *want.Size)
	line("sha256", *got.SHA256, *want.SHA256)
	line("image_base", *got.ImageBase, *want.ImageBase)
	line("sections", *got.Sections, *want.Sections)
	if !agree {
		_, _ = fmt.Fprintln(stderr, "NOT THE TARGET")
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "TARGET OK")
	return 0
}
