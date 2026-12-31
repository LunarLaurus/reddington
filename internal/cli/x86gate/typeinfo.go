package x86gate

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/typeinfo"
	"reddington/internal/settings"
)

// runTypeinfo decodes the Borland type descriptor at each address given and, one level down, every field of it that is
// itself a descriptor (the type a pointer type points to). It is for the operator: a regress line names the descriptor a
// source gets wrong by address, and this says what the original's holds, its name among it. Exit 1 when an address is
// not a descriptor.
func runTypeinfo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reddington-x86gate typeinfo", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := settings.New(fs, settings.ProcessEnv)
	target := set.String(settings.Target)
	header := fs.String("classes", "", "write C++ declarations of every class the program's records describe to this file")
	symbols := fs.String("class-symbols", "", "with --classes, write the symbol map entries of those classes to this file")
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "typeinfo: "+err.Error())
	}
	if *target == "" || (fs.NArg() == 0 && *header == "") {
		return usageError(stderr, "typeinfo needs --target and one or more addresses")
	}
	data, err := os.ReadFile(*target)
	if err != nil {
		return usageError(stderr, "typeinfo: "+err.Error())
	}
	img, err := pe.Parse(data)
	if err != nil {
		return usageError(stderr, "typeinfo: "+err.Error())
	}
	if *header != "" {
		return writeClasses(img, *header, *symbols, stdout, stderr)
	}
	code := 0
	for _, arg := range fs.Args() {
		va, err := strconv.ParseUint(arg, 0, 32)
		if err != nil {
			return usageError(stderr, "typeinfo: an address is a number, for example 0x0043766f: "+arg)
		}
		d, err := typeinfo.Decode(img.ReadAt, uint32(va))
		if err != nil {
			_, _ = fmt.Fprintf(stdout, "0x%08x: not a type descriptor\n", va)
			code = 1
			continue
		}
		_, _ = fmt.Fprintln(stdout, d.String())
		for _, f := range d.Fields {
			if inner, err := typeinfo.Decode(img.ReadAt, f); err == nil {
				_, _ = fmt.Fprintln(stdout, "  "+inner.String())
			}
		}
	}
	return code
}

// executableSection is IMAGE_SCN_MEM_EXECUTE.
const executableSection = 0x20000000

// classRecords finds the class records through the virtual tables, and says whether an address is in the code.
func classRecords(img *pe.Image) ([]uint32, []typeinfo.VTable, func(uint32) bool) {
	code := func(va uint32) bool {
		for _, s := range img.Sections {
			if s.Characteristics&executableSection != 0 && va >= s.VA && va < s.VA+s.VirtualSize {
				return true
			}
		}
		return false
	}
	var tables []typeinfo.VTable
	var records []uint32
	for _, s := range img.Sections {
		start := s.VA
		for va := start; va+16 <= start+s.VirtualSize; va += 4 {
			b, err := img.ReadAt(va, 16)
			if err != nil {
				continue
			}
			record := binary.LittleEndian.Uint32(b)
			if !code(record) || binary.LittleEndian.Uint64(b[4:]) != 0 || !code(binary.LittleEndian.Uint32(b[12:])) {
				continue
			}
			if _, err := typeinfo.DecodeClass(img.ReadAt, record); err == nil {
				tables = append(tables, typeinfo.VTable{Address: va, Record: record})
				records = append(records, record)
			}
		}
	}
	return records, tables, code
}

// writeClasses finds the class records through the virtual tables, whose headers are a record's address and two zero
// words, and writes the declarations and symbols of every class found and of what each is built from.
func writeClasses(img *pe.Image, header, symbols string, stdout, stderr io.Writer) int {
	records, tables, code := classRecords(img)
	declared, mapped := typeinfo.Declarations(img.ReadAt, records, tables, code)
	for path, text := range map[string]string{header: declared, symbols: mapped} {
		if path == "" {
			continue
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			return usageError(stderr, "typeinfo: "+err.Error())
		}
	}
	_, _ = fmt.Fprintf(stdout, "%d virtual tables, %d classes declared\n", len(tables), strings.Count(declared, "\nclass ")+strings.Count(declared, "\ntemplate "))
	return 0
}
