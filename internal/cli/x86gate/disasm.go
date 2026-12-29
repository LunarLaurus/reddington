package x86gate

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/pe"
	"reddington/internal/settings"
)

// maxDisasm is the most bytes one listing covers; no function is near it.
const maxDisasm = 1 << 20

// runDisasm prints the instructions of one function of a 32-bit program. A byte that starts no instruction is shown as
// (bad) and the listing goes on at the next one.
func runDisasm(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reddington-x86gate disasm", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := settings.New(fs, settings.ProcessEnv)
	target := set.String(settings.X86Target)
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "disasm: "+err.Error())
	}
	exe := *target
	if fs.NArg() == 3 {
		exe = fs.Arg(2)
	}
	if fs.NArg() < 2 || fs.NArg() > 3 || exe == "" {
		return usageError(stderr, "disasm: give ADDRESS SIZE and the program (EXE or --target)")
	}
	va, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(fs.Arg(0)), "0x"), 16, 32)
	if err != nil {
		return usageError(stderr, "disasm: the address is not a hexadecimal number")
	}
	size, err := strconv.Atoi(fs.Arg(1))
	if err != nil || size < 1 || size > maxDisasm {
		return usageError(stderr, "disasm: the size is not a count of bytes")
	}
	fail := func(err error) int {
		_, _ = fmt.Fprintf(stderr, "disasm: %v\n", err)
		return 1
	}
	raw, err := os.ReadFile(exe) //nolint:gosec // G304: the program the person named
	if err != nil {
		return fail(err)
	}
	img, err := pe.Parse(raw)
	if err != nil {
		return fail(err)
	}
	code, err := img.ReadAt(uint32(va), size)
	if err != nil {
		return fail(err)
	}
	for at := 0; at < len(code); {
		length, text := 1, "(bad)"
		pc := va + uint64(at) //nolint:gosec // G115: at is not negative
		if inst, err := x86asm.Decode(code[at:], 32); err == nil {
			length, text = inst.Len, strings.Join(strings.Fields(x86asm.IntelSyntax(inst, pc, nil)), " ")
		}
		_, _ = fmt.Fprintf(stdout, "0x%08x  %-24s %s\n", pc, fmt.Sprintf("% x", code[at:at+length]), text)
		at += length
	}
	return 0
}
