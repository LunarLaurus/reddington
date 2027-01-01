package gate

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Compiler is a compiler the gate can run: where its driver is, how it is run and which switches a source may name.
type Compiler struct {
	// ID is the value of --compiler.
	ID string
	// Program is the driver's path under the compiler directory.
	Program string
	// Runner is how the driver runs when --runner is not given: "native" or "wine".
	Runner string
	// Order is the byte order of the objects it writes.
	Order binary.ByteOrder
	// allowed matches every switch a function list or a source header may name.
	allowed []*regexp.Regexp
	// pragmas are the pragmas beyond the shared ones that a source may use under this compiler.
	pragmas map[string]bool
	// preprocessSwitch stops the driver after preprocessing. namesPreprocessed says that the driver then names its own
	// output, after the source, in place of taking -o.
	preprocessSwitch  string
	namesPreprocessed bool
	// plainPreprocessor says that preprocessing alone does not know // comments, whatever -Xcpluscomm says.
	plainPreprocessor bool
}

func patterns(list ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(list))
	for i, p := range list {
		out[i] = regexp.MustCompile(`^(?:` + p + `)$`)
	}
	return out
}

// shared are the switches both compiler families take. None names a file or a program.
var shared = []string{`-O[0-3]?`, `-g[0-3]?`, `-mips[1-4]`, `-G[0-9]+`, `-D[A-Za-z_][A-Za-z0-9_]*(=[A-Za-z0-9_]*)?`}

// compilers are the supported compilers by ID.
var compilers = map[string]Compiler{
	// SN/Cygnus GCC 2.9 for the PlayStation 2 Emotion Engine, a Windows program.
	"ee-gcc-2.9-991111": {ID: "ee-gcc-2.9-991111", Program: "bin/ee-gcc.exe", Runner: "wine", Order: binary.LittleEndian,
		preprocessSwitch: "-E",
		allowed:          patterns(append([]string{`-Os`, `-f[a-z0-9-]+`, `-m[a-z0-9-]+`, `-W[a-z0-9-]*`}, shared...)...)},
	// IDO 5.3 for the Nintendo 64, as the recompiled native programs.
	"ido-5.3": {ID: "ido-5.3", Program: "cc", Runner: "native", Order: binary.BigEndian,
		preprocessSwitch: "-P", namesPreprocessed: true, plainPreprocessor: true,
		allowed: patterns(append([]string{`-Xfullwarn`, `-Xcpluscomm`, `-fullwarn`, `-signed`, `-nostdinc`, `-non_shared`, `-32`,
			`-Wab,-r4300_mul`, `-Wo,-loopunroll,[0-9]+`, `-woff`}, shared...)...),
		// IDO ignores it and writes no code for it: asm-processor, which would, is never run. A project's partly matched
		// files carry it for the functions still open.
		pragmas: map[string]bool{"GLOBAL_ASM": true}},
}

// warningList is the value of IDO's -woff, such as "649,838".
var warningList = regexp.MustCompile(`^[0-9]+(,[0-9]+)*$`)

// CompilerByID returns the compiler called id.
func CompilerByID(id string) (Compiler, error) {
	if c, ok := compilers[id]; ok {
		return c, nil
	}
	ids := make([]string, 0, len(compilers))
	for k := range compilers {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	return Compiler{}, fmt.Errorf("compiler %q is not one of %s", id, strings.Join(ids, ", "))
}

// CheckSwitches refuses any switch that is not on the compiler's allow list.
func (c Compiler) CheckSwitches(flags []string) error {
next:
	for i, f := range flags {
		if i > 0 && flags[i-1] == "-woff" && warningList.MatchString(f) {
			continue
		}
		for _, re := range c.allowed {
			if re.MatchString(f) {
				continue next
			}
		}
		return fmt.Errorf("switch %q is not allowed for %s", f, c.ID)
	}
	return nil
}
