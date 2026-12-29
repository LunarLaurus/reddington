// Package scores reads and writes a decompilation project's score table, tables/scores.csv, and the table of hand-written
// signs beside it, tables/asm.csv. Both hold names and figures only: no source text and no byte of the target. A row is
// about one state of one source: when the source has changed since, the row is stale and nothing is taken from it.
package scores

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/gate"
)

// Row is one function's counts of what is wrong with it, lane by lane. All zero is a match. No total is stored, so that the
// points of a lane can change without a new run.
type Row struct {
	// Program is the file name of the target program, as SIMANTW.EXE.
	Program string
	// Address is the function's address, 0x00401000 or, in a 16-bit program, 1:552a.
	Address string
	gate.Distance
	// SourceHash is SourceHash of the source the function was compiled from.
	SourceHash string
}

// Sign says whether the target's bytes of a function written in assembly show that a person wrote them.
type Sign struct {
	Program, Address string
	Signed           bool
	SourceHash       string
}

const (
	scoreHeader = "program,address,order,inserted,deleted,moved,size,slots,regs_local,regs_eval,bytes,aligned_bytes," +
		"references,data,body,masked,no_ret,bases,source_sha256"
	signHeader = "program,address,sign,source_sha256"
)

// counts are the row's counts in the order of the table's columns.
func counts(r *Row) []*int {
	return []*int{&r.Order, &r.Inserted, &r.Deleted, &r.Moved, &r.Size, &r.Slots, &r.RegsLocal, &r.RegsEval, &r.Bytes,
		&r.AlignedBytes, &r.References, &r.Data, &r.Body, &r.Masked, &r.NoRet, &r.Bases}
}

// SourceHash is the SHA-256 of a source with its line ends made the same, so that a checkout on Windows and one on Linux
// give one value.
func SourceHash(source []byte) string {
	sum := sha256.Sum256(bytes.ReplaceAll(source, []byte("\r\n"), []byte("\n")))
	return hex.EncodeToString(sum[:])
}

// Key is how a row is found: the program in lower case and the address as a number, so that 0x401000 and 0x00401000, and
// 1:552A and 1:552a, are one.
func Key(program, address string) string {
	a := strings.ToLower(strings.TrimSpace(address))
	if seg, off, ok := strings.Cut(a, ":"); ok {
		s, err1 := strconv.ParseUint(seg, 10, 16)
		o, err2 := strconv.ParseUint(off, 16, 16)
		if err1 == nil && err2 == nil {
			a = fmt.Sprintf("%d:%04x", s, o)
		}
	} else if v, err := strconv.ParseUint(strings.TrimPrefix(a, "0x"), 16, 32); err == nil {
		a = fmt.Sprintf("0x%08x", v)
	}
	return strings.ToLower(program) + " " + a
}

// records reads a table whose first line is header, or nothing when the file is not there.
func records(path, header string) ([][]string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: a table of the project
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r := csv.NewReader(bytes.NewReader(data))
	r.Comment = '#'
	all, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(all) == 0 || strings.Join(all[0], ",") != header {
		return nil, fmt.Errorf("%s: the first line must be %s", path, header)
	}
	return all[1:], nil
}

// Read reads the score table by Key; it is empty when there is none.
func Read(path string) (map[string]Row, error) {
	all, err := records(path, scoreHeader)
	if err != nil {
		return nil, err
	}
	out := map[string]Row{}
	for _, rec := range all {
		row := Row{Program: rec[0], Address: rec[1], SourceHash: rec[len(rec)-1]}
		for i, into := range counts(&row) {
			if *into, err = strconv.Atoi(rec[2+i]); err != nil || *into < 0 {
				return nil, fmt.Errorf("%s: %s %s: %q is not a count", path, rec[0], rec[1], rec[2+i])
			}
		}
		out[Key(row.Program, row.Address)] = row
	}
	return out, nil
}

// ReadSigns reads the table of hand-written signs by Key; it is empty when there is none.
func ReadSigns(path string) (map[string]Sign, error) {
	all, err := records(path, signHeader)
	if err != nil {
		return nil, err
	}
	out := map[string]Sign{}
	for _, rec := range all {
		out[Key(rec[0], rec[1])] = Sign{Program: rec[0], Address: rec[1], Signed: rec[2] == "yes", SourceHash: rec[3]}
	}
	return out, nil
}

// Update writes the rows of one run into the table: the rows of the functions the run looked at are replaced, and those it
// could not score are dropped. The rows of every other function, of this program and of the others, stay.
func Update(path string, looked []string, rows []Row) error {
	old, err := Read(path)
	if err != nil {
		return err
	}
	if old == nil {
		old = map[string]Row{}
	}
	for _, key := range looked {
		delete(old, key)
	}
	for _, r := range rows {
		old[Key(r.Program, r.Address)] = r
	}
	lines := make([][]string, 0, len(old))
	for _, key := range sorted(old) {
		r := old[key]
		line := []string{r.Program, r.Address}
		for _, v := range counts(&r) {
			line = append(line, strconv.Itoa(*v))
		}
		lines = append(lines, append(line, r.SourceHash))
	}
	return write(path, scoreHeader, lines)
}

// UpdateSigns is Update for the table of signs.
func UpdateSigns(path string, looked []string, signs []Sign) error {
	old, err := ReadSigns(path)
	if err != nil {
		return err
	}
	if old == nil {
		old = map[string]Sign{}
	}
	for _, key := range looked {
		delete(old, key)
	}
	for _, s := range signs {
		old[Key(s.Program, s.Address)] = s
	}
	lines := make([][]string, 0, len(old))
	for _, key := range sorted(old) {
		s := old[key]
		sign := "no"
		if s.Signed {
			sign = "yes"
		}
		lines = append(lines, []string{s.Program, s.Address, sign, s.SourceHash})
	}
	return write(path, signHeader, lines)
}

func sorted[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func write(path, header string, lines [][]string) error {
	var b bytes.Buffer
	b.WriteString(header + "\n")
	w := csv.NewWriter(&b)
	if err := w.WriteAll(lines); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, b.Bytes(), 0o644) //nolint:gosec // G306: a file of the repository
}
