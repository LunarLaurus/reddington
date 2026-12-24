// Package landing puts functions that Reddington itself proved SAME onto a project's main branch: it writes their sources
// on a branch of the project's repository, regenerates the two files the project's check reads, opens a pull request
// through prbot, merges it with a merge commit when the check is green, and when the check is red bisects the batch and
// records the function that breaks it as refused. It decides nothing about whether a function matches: its input is a batch
// that the gate already proved.
package landing

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/attribution"
)

// maxSourceBytes bounds one source, as the gate does.
const maxSourceBytes = 4 << 20

// Function is one function of a batch: a row of the rounds table.
type Function struct {
	// Name is the entry the function has in the project's list, for example "demo_00401000".
	Name string
	// Address is the function's start.
	Address uint32
	// Size is the function's own size in bytes, as the gate proved it.
	Size int
	// Kind and Form say which reader wrote the candidate; they are carried for the report only.
	Kind, Form string
	// Flags are the compiler switches the gate used.
	Flags string
}

// Unit is one source file and every function it holds. A file is landed whole or not at all: it is one unit of the cap and
// of the bisect.
type Unit struct {
	// File is the bare file name, for example "demo_00401000.cpp".
	File string
	// Source is the file's text.
	Source []byte
	// Functions are the functions the file holds, in address order. The first is the one its header names.
	Functions []Function
}

// Count is the number of functions in the unit.
func (u Unit) Count() int { return len(u.Functions) }

// Lowest is the lowest address of the unit.
func (u Unit) Lowest() uint32 {
	low := u.Functions[0].Address
	for _, f := range u.Functions {
		if f.Address < low {
			low = f.Address
		}
	}
	return low
}

// Batch is what a rounds run proved, and the release that proved it.
type Batch struct {
	// ReleaseTag names the Reddington release whose gate proved the functions.
	ReleaseTag string
	// Units are the sources, ordered by their lowest address.
	Units []Unit
	// Symbols are the names the sources need, from accepted-symbols.toml, with the addresses the target gives them. Landing
	// compares them with the project's symbol map after the sync and does not edit the map.
	Symbols map[string]uint32
}

var (
	// A file name of at most 63 characters, so the function names made from it fit the coordinator's limit of 64.
	fileNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,58}\.(cpp|c)$`)
	headerPattern   = regexp.MustCompile(`^//\s*0x([0-9a-fA-F]{8})\s+MATCH\b(.*)$`)
)

// ReadBatch reads the output folder of `reddington-x86gate rounds`: accepted.csv, the sources under accepted/, and
// accepted-symbols.toml when there is one. The folder is data, not a promise: every file name must be a bare name, every
// source a regular file under the gate's size limit with none of the forbidden forms, and every row must agree with the
// header of its source. The symbols file is parsed and kept in Batch.Symbols; Land refuses the batch when the project's map
// lacks one of them, because landing does not edit the symbol map. The release tag is required because the table does not carry it.
func ReadBatch(dir, releaseTag string) (Batch, error) {
	if !attribution.ValidReleaseTag(releaseTag) {
		return Batch{}, errors.New("landing: the release tag that proved the batch is required (letters, digits, dots, hyphens)")
	}
	var symbols map[string]uint32
	if raw, err := os.ReadFile(filepath.Join(dir, "accepted-symbols.toml")); err == nil { //nolint:gosec // G304: the batch folder the operator names
		if symbols, err = gate.ParseSymbols(raw); err != nil {
			return Batch{}, fmt.Errorf("landing: accepted-symbols.toml: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return Batch{}, fmt.Errorf("landing: %w", err)
	}
	rows, err := readRows(filepath.Join(dir, "accepted.csv"))
	if err != nil {
		return Batch{}, err
	}
	if len(rows) == 0 {
		return Batch{}, errors.New("landing: accepted.csv has no row")
	}
	byFile := map[string][]rawRow{}
	seen := map[uint32]bool{}
	for _, r := range rows {
		if seen[r.address] {
			return Batch{}, fmt.Errorf("landing: accepted.csv names 0x%08x twice", r.address)
		}
		seen[r.address] = true
		byFile[r.file] = append(byFile[r.file], r)
	}
	files := make([]string, 0, len(byFile))
	for f := range byFile {
		files = append(files, f)
	}
	sort.Strings(files)
	var units []Unit
	for _, file := range files {
		unit, err := readUnit(filepath.Join(dir, "accepted"), file, byFile[file])
		if err != nil {
			return Batch{}, err
		}
		units = append(units, unit)
	}
	sort.Slice(units, func(i, j int) bool { return units[i].Lowest() < units[j].Lowest() })
	return Batch{ReleaseTag: releaseTag, Units: units, Symbols: symbols}, nil
}

type rawRow struct {
	address                 uint32
	size                    int
	kind, form, flags, file string
}

func readRows(path string) ([]rawRow, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the batch folder the operator names
	if err != nil {
		return nil, fmt.Errorf("landing: %w", err)
	}
	defer func() { _ = f.Close() }()
	r := csv.NewReader(f)
	r.FieldsPerRecord = 6
	head, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("landing: accepted.csv: %w", err)
	}
	if strings.Join(head, ",") != "address,size,kind,form,flags,file" {
		return nil, errors.New("landing: accepted.csv does not have the columns address,size,kind,form,flags,file")
	}
	var rows []rawRow
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			return rows, nil
		}
		if err != nil {
			return nil, fmt.Errorf("landing: accepted.csv: %w", err)
		}
		text, ok := strings.CutPrefix(rec[0], "0x")
		addr, perr := strconv.ParseUint(text, 16, 32)
		size, serr := strconv.Atoi(rec[1])
		if !ok || len(text) != 8 || perr != nil || serr != nil || size < 1 || size > gate.MaxFunctionSize {
			return nil, fmt.Errorf("landing: accepted.csv: a row with address %q size %q is not 0x and eight hex digits, and a size from 1", rec[0], rec[1])
		}
		if !fileNamePattern.MatchString(rec[5]) {
			return nil, fmt.Errorf("landing: accepted.csv: %q is not a bare source file name", rec[5])
		}
		rows = append(rows, rawRow{uint32(addr), size, rec[2], rec[3], strings.Join(strings.Fields(rec[4]), " "), rec[5]})
	}
}

func readUnit(dir, file string, rows []rawRow) (Unit, error) {
	path := filepath.Join(dir, file)
	info, err := os.Lstat(path)
	if err != nil {
		return Unit{}, fmt.Errorf("landing: %s: %w", file, err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxSourceBytes {
		return Unit{}, fmt.Errorf("landing: %s is not a regular source file under %d bytes", file, maxSourceBytes)
	}
	src, err := os.ReadFile(path) //nolint:gosec // G304: a regular file named in the batch folder
	if err != nil {
		return Unit{}, fmt.Errorf("landing: %w", err)
	}
	if token := gate.ScanForbidden(src); token != "" {
		return Unit{}, fmt.Errorf("landing: %s holds the forbidden form %q", file, token)
	}
	first := firstLine(src)
	m := headerPattern.FindStringSubmatch(first)
	if m == nil {
		return Unit{}, fmt.Errorf("landing: %s does not start with a `// 0xADDRESS MATCH` header", file)
	}
	wide, _ := strconv.ParseUint(m[1], 16, 32)
	headerAddr := uint32(wide) //nolint:gosec // G115: parsed with a bit size of 32
	size, found, err := gate.HeaderSize(src)
	if err != nil || !found {
		return Unit{}, fmt.Errorf("landing: %s has no valid size= in its header", file)
	}
	flags := headerFlagsOf(m[2])
	var fns []Function
	primary := false
	for _, r := range rows {
		if r.flags != flags && r.address == headerAddr {
			return Unit{}, fmt.Errorf("landing: %s: the row says flags %q, the header %q", file, r.flags, flags)
		}
		if r.address == headerAddr {
			primary = true
			if r.size != size {
				return Unit{}, fmt.Errorf("landing: %s: the row says size %d, the header %d", file, r.size, size)
			}
		}
		fns = append(fns, Function{Address: r.address, Size: r.size, Kind: r.kind, Form: r.form, Flags: r.flags})
	}
	if !primary {
		return Unit{}, fmt.Errorf("landing: %s: no row has the address 0x%08x of its header", file, headerAddr)
	}
	sort.Slice(fns, func(i, j int) bool { return fns[i].Address < fns[j].Address })
	name := strings.TrimSuffix(file, filepath.Ext(file))
	prefix := name + "_"
	if strings.HasSuffix(name, fmt.Sprintf("%08x", headerAddr)) {
		prefix = strings.TrimSuffix(name, fmt.Sprintf("%08x", headerAddr))
	}
	for i := range fns {
		fns[i].Name = fmt.Sprintf("%s%08x", prefix, fns[i].Address)
	}
	// The header's own function comes first, then the rest in address order.
	sort.SliceStable(fns, func(i, j int) bool {
		return fns[i].Address == headerAddr && fns[j].Address != headerAddr
	})
	return Unit{File: file, Source: src, Functions: fns}, nil
}

func firstLine(src []byte) string {
	for _, line := range strings.Split(string(src), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return ""
}

// headerFlagsOf reads the switch set of a header line's text after MATCH.
func headerFlagsOf(rest string) string {
	_, after, ok := strings.Cut(rest, "flags=")
	if !ok {
		return ""
	}
	return strings.Join(strings.Fields(after[:gate.FlagsValueEnd(after)]), " ")
}
