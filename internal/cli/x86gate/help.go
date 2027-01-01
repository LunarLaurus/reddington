package x86gate

import (
	"fmt"
	"io"
	"sort"

	"reddington/internal/cliargs"
)

// discard runs a command for its flag set alone (see cliargs.Command).
func discard(run func([]string, io.Writer, io.Writer) int) func() {
	return func() { run(nil, io.Discard, io.Discard) }
}

// commandHelp is what each subcommand does, and the function that declares its flags.
func commandHelp() map[string]struct {
	summary string
	run     func()
} {
	type entry = struct {
		summary string
		run     func()
	}
	gated := func(run func() int) func() { return func() { run() } }
	return map[string]entry{
		"adopt":   {"Take another project's decompiled C into this one, even when it does not build.", discard(runAdopt)},
		"asm":     {"Find handwritten functions and write their assembler sources.", discard(runAsm)},
		"asm16":   {"Write assembler sources for hand-written 16-bit functions.", discard(runAsm16)},
		"basedon": {"Write drafts from the closest matched source, to be searched.", discard(runBasedon)},
		"census":  {"Count what is left to match, by shape.", discard(runCensus)},
		"unjump":  {"Write sources again with fewer gotos, doing the same.", discard(runUnjump)},
		"classes": {"Work out the layout of each C++ class of a Visual C++ program, and write its header.", discard(runClasses)},
		"cleanups": {"Add the exception clean-up routines of matched parents.", gated(func() int {
			return runCleanups(nil, io.Discard, io.Discard, nil)
		})},
		"destructors": {"Write the destructor of every class the program's records give one.", gated(func() int {
			return runDestructors(nil, io.Discard, io.Discard, nil)
		})},
		"diff": {"Show a source's instructions beside the target's.", gated(func() int {
			return runDiff(nil, io.Discard, io.Discard, nil)
		})},
		"draft": {"Write a first source for functions that have none.", discard(runDraft)},
		"keep": {"Keep the nearest attempt at every function.", gated(func() int {
			return runKeep(nil, io.Discard, io.Discard, nil)
		})},
		"name": {"Give a function a guessed name with a marker that keeps its address name, or list the names.", gated(func() int {
			return runName(nil, io.Discard, io.Discard, nil)
		})},
		"shapes": {"Write how each function is called, for a decompiler.", discard(runShapes)},
		"sweep": {"Gate, search and keep every open function, or a folder of drafts.", gated(func() int {
			return runSweep(nil, io.Discard, io.Discard, nil)
		})},
		"score": {"List the open sources, nearest first.", gated(func() int {
			return runScore(nil, io.Discard, io.Discard, nil)
		})},
		"disasm":   {"Show one function of the program as disassembly.", discard(runDisasm)},
		"libmap":   {"Name the library functions of a 16-bit program.", discard(runLibmatch)},
		"identify": {"Rank the toolsets a program may have been built with.", discard(runIdentify)},
		"libmatch": {"Name library functions, which nobody needs to write.", discard(runLibmatch)},
		"lint":     {"Check the text of the sources for forced code and fixed addresses.", discard(runLint)},
		"map":      {"List the functions of a program and name what they call.", discard(runMap)},
		"nearmiss": {"Gather the near misses of all searches and find the missing rewrite.", discard(runNearmiss)},
		"open":     {"Write or check the list of open functions.", discard(runOpen)},
		"relink": {"Link a Borland program again with the matched sources in it, and compare every byte.", gated(func() int {
			return runRelink(nil, io.Discard, io.Discard, nil)
		})},
		"port": {"Reuse the matches of another release or program.", gated(func() int {
			return runPort(nil, io.Discard, io.Discard, nil)
		})},
		"regress": {"Check every function of a list.", gated(func() int {
			return runRegress(nil, io.Discard, io.Discard, nil)
		})},
		"rounds": {"Match getters, setters, wrappers, constructors and destructors in rounds.", gated(func() int {
			return runRounds(nil, io.Discard, io.Discard, nil)
		})},
		"scaffold": {"Write a new decompilation repository for a target, or refresh its template files.", discard(runScaffold)},
		"search": {"Turn a draft that is close into a match (the permuter).", gated(func() int {
			return runSearch(nil, io.Discard, io.Discard, nil)
		})},
		"seeds":   {"Write one round of getters and setters.", discard(runSeeds)},
		"similar": {"Find the matched source to learn from.", discard(runSimilar)},
		"stitch": {"Write the compiled bytes of a list into a copy of the target and compare the image.", gated(func() int {
			return runStitch(nil, io.Discard, io.Discard, nil)
		})},
		"survey": {"List a program's modules.", discard(runSurvey)},
		"switches": {"Say which compiler switches reproduce the functions of a probe file.", gated(func() int {
			return runSwitches(nil, io.Discard, io.Discard, nil)
		})},
		"symbols": {"Write or check the symbol file from the matched sources.", gated(func() int {
			return runSymbols(nil, io.Discard, io.Discard, nil)
		})},
		"tables":   {"Write or check the tables of a Borland program's classes.", discard(runTables)},
		"twins":    {"Match code that equals a matched function except for addresses.", discard(runTwins)},
		"typeinfo": {"Read a Borland type descriptor.", discard(runTypeinfo)},
	}
}

// helpTable is the program's help: the global usage and one text for each subcommand.
func helpTable() cliargs.HelpTable {
	commands := commandHelp()
	table := cliargs.HelpTable{Commands: map[string]func(io.Writer){}}
	for name, c := range commands {
		table.Commands[name] = cliargs.Command(Program+" "+name+" [flags]", c.summary, c.run)
	}
	single := cliargs.Command(Program+" --target EXE --function NAME --compiler-dir DIR [flags]",
		"Decide whether one source reproduces one function: 0 same, 1 different, 2 not compiled or refused, 3 bad\n"+
			"arguments, 4 same instructions in moved blocks (never a match).",
		func() { runSingle(nil, io.Discard, io.Discard, nil) })
	table.Usage = func(w io.Writer) {
		single(w)
		names := make([]string, 0, len(commands))
		for name := range commands {
			names = append(names, name)
		}
		sort.Strings(names)
		_, _ = fmt.Fprint(w, "\nCommands (\""+Program+" help <command>\" prints its flags):\n")
		for _, name := range names {
			_, _ = fmt.Fprintf(w, "  %-9s %s\n", name, commands[name].summary)
		}
	}
	return table
}
