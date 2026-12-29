package verifytarget

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// peImage is a header-only 32-bit x86 image of the given length.
func peImage(length int) []byte {
	d := make([]byte, length)
	copy(d, "MZ")
	binary.LittleEndian.PutUint32(d[0x3C:], 0x80)
	copy(d[0x80:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(d[0x84:], 0x14C)
	binary.LittleEndian.PutUint16(d[0x86:], 6)
	binary.LittleEndian.PutUint32(d[0x80+52:], 0x400000)
	return d
}

func verify(t *testing.T, record string, exe []byte) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "x.exe")
	if err := os.WriteFile(path, exe, 0o600); err != nil {
		t.Fatal(err)
	}
	if record != "" {
		if err := os.WriteFile(filepath.Join(dir, "target.json"), []byte(record), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out, errs bytes.Buffer
	code = Run(dir, path, &out, &errs)
	return code, out.String(), errs.String()
}

func record(exe []byte) string {
	sum := sha256.Sum256(exe)
	return fmt.Sprintf(`{"size": %d, "sha256": "%s", "image_base": "0x400000", "sections": 6}`,
		len(exe), hex.EncodeToString(sum[:]))
}

func TestTheTargetIsAccepted(t *testing.T) {
	exe := peImage(4096)
	code, out, errs := verify(t, record(exe), exe)
	if code != 0 || !strings.HasSuffix(out, "TARGET OK\n") || !strings.Contains(out, "ok    size       4096\n") {
		t.Errorf("code %d\n%s%s", code, out, errs)
	}
}

func TestAnotherExecutableIsNamedByWhatDiffers(t *testing.T) {
	exe := peImage(4096)
	other := bytes.Clone(exe)
	other[2000] = 1
	code, out, errs := verify(t, record(exe), other)
	if code != 1 || !strings.Contains(out, "ok    image_base 0x400000\n") || !strings.Contains(out, "FAIL  sha256     ") ||
		!strings.Contains(out, "(target.json: ") || !strings.Contains(errs, "NOT THE TARGET") {
		t.Errorf("code %d\n%s%s", code, out, errs)
	}
}

func TestA16BitExecutableIsRefused(t *testing.T) {
	d := make([]byte, 256)
	copy(d, "MZ")
	binary.LittleEndian.PutUint32(d[0x3C:], 0x80)
	copy(d[0x80:], "NE")
	code, _, errs := verify(t, record(peImage(4096)), d)
	if code != 1 || !strings.Contains(errs, "no PE header") {
		t.Errorf("code %d\n%s", code, errs)
	}
}

func TestARecordThatIsMissingOrIncompleteIsAnError(t *testing.T) {
	for name, rec := range map[string]string{"missing": "", "no sections": `{"size": 1, "sha256": "a", "image_base": "0x1"}`} {
		if code, out, errs := verify(t, rec, peImage(4096)); code != 2 || errs == "" {
			t.Errorf("%s: code %d\n%s%s", name, code, out, errs)
		}
	}
}
