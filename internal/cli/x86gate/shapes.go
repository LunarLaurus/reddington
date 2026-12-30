package x86gate

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/census"
	"reddington/internal/adapters/x86/draft"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/foreign"
	"reddington/internal/settings"
)

// runShapes writes how every function of --table is called (address, convention, parameter count), read from the
// target's code. A decompiler that is told this shows the object and the arguments of each call:
// scripts/ghidra/ExportDecompiled.java takes the file as shapes=FILE. With --learn, a signature that a matched source
// declares replaces the one read from the code, and gives the narrow types as a fourth column.
func runShapes(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reddington-x86gate shapes", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := settings.New(fs, settings.ProcessEnv)
	target := set.String(settings.Target)
	table := set.String(settings.X86Table)
	out := set.String(settings.X86Out)
	learnFrom := set.List(settings.X86Learn)
	fail := func(err error) int { return usageError(stderr, "shapes: "+err.Error()) }
	if err := set.Parse(args); err != nil {
		return fail(err)
	}
	if *target == "" || *table == "" || *out == "" {
		return fail(fmt.Errorf("--target, --table and --out are required"))
	}
	data, err := os.ReadFile(*target)
	if err != nil {
		return fail(err)
	}
	img, err := pe.Parse(data)
	if err != nil {
		return fail(err)
	}
	raw, err := os.ReadFile(*table)
	if err != nil {
		return fail(err)
	}
	rows, err := census.ReadTable(bytes.NewReader(raw))
	if err != nil {
		return fail(err)
	}
	header, err := learnedHeader(*learnFrom)
	if err != nil {
		return fail(err)
	}
	proven := map[uint32]foreign.Signature{}
	for _, s := range foreign.NewHeader(header).Signatures() {
		proven[s.Address] = s
	}
	starts := make([]uint32, len(rows))
	for i, r := range rows {
		starts[i] = r.Address
	}
	starts, _ = draft.Functions(img, starts)
	sort.Slice(starts, func(i, j int) bool { return starts[i] < starts[j] })
	shapes := draft.NewProgram(img, starts, nil, false).Shapes()
	var b strings.Builder
	said, learnt := 0, 0
	for _, a := range starts {
		if s, ok := proven[a]; ok {
			b.WriteString(provenShape(s))
			said, learnt = said+1, learnt+1
			continue
		}
		shape, known := shapes[a]
		if !known {
			continue
		}
		if convention, n, ok := shape.Prototype(); ok {
			fmt.Fprintf(&b, "%08x\t%s\t%d\n", a, convention, n)
			said++
		}
	}
	if err := os.WriteFile(*out, []byte(b.String()), 0o600); err != nil {
		return fail(err)
	}
	_, _ = fmt.Fprintf(stdout, "%d functions: %d with a known shape, %d of them from matched sources\n", len(starts), said, learnt)
	return 0
}

// provenShape is the line of a signature a matched source declares. Only a narrow type is said: the decompiler cannot
// see the size of one for itself, a void result would hide one that a caller reads, and a pointer to a type that another
// source declares would clash with what the decompiler finds. The object of a method counts as a parameter.
func provenShape(s foreign.Signature) string {
	narrow := map[string]string{"bool": "bool", "char": "char", "uint1": "unsigned char", "int2": "short",
		"uint2": "unsigned short", "float4": "float", "float8": "double"}
	types := make([]string, len(s.Params))
	for i, p := range s.Params {
		types[i] = narrow[p]
	}
	count := len(s.Params)
	if s.Convention == "__thiscall" {
		count++
	}
	return fmt.Sprintf("%08x\t%s\t%d\t%s;%s\n", s.Address, s.Convention, count, narrow[s.Result], strings.Join(types, ","))
}
