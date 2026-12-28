package x86gate

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"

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
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "typeinfo: "+err.Error())
	}
	if *target == "" || fs.NArg() == 0 {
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
