package settings

// Settings every mode of reddington-x86gate shares, beyond the shared target, compiler directory and symbol map.
var (
	// X86Functions is the function list the gate reads.
	X86Functions = define(Spec{Key: "x86gate.functions", Command: "reddington-x86gate", Flag: "functions",
		Default: ".reddington/functions.toml", FlagOnly: "it selects what the gate compares, and a verify command inherits the environment",
		Help: "path of the function list"})
	// X86Target is the target the gate compares against.
	X86Target = define(Spec{Key: "x86gate.target", Command: "reddington-x86gate", Flag: "target", FlagOnly: "it selects what the gate compares",
		Help: "path of the target PE executable"})
	// X86SymbolsFile is the symbol map the gate resolves calls and globals with.
	X86SymbolsFile = define(Spec{Key: "x86gate.symbols", Command: "reddington-x86gate", Flag: "symbols", FlagOnly: "it selects what the gate compares",
		Help: "symbol map used to resolve calls and globals: TOML of names and addresses, or a 16-bit program's .SYM file"})
	// X86CompilerDir is the compiler the gate compiles with.
	X86CompilerDir = define(Spec{Key: "x86gate.compiler_dir", Command: "reddington-x86gate", Flag: "compiler-dir", FlagOnly: "it selects what the gate compiles with",
		Help: "root of the unpacked compiler"})
	// X86CompilerProgram is the program that runs the compiler.
	X86CompilerProgram = define(Spec{Key: "x86gate.compiler_program", Command: "reddington-x86gate", Flag: "compiler-program", DefaultDoc: "REDDINGTON_COMPILER_<PROFILE>, then the profile's programs under the compiler directory",
		FlagOnly: "it selects what the gate compiles with",
		Help:     "the program that runs the compiler, original or an Anachron-R -r build"})
	// X86CompilerKind says whether the compiler program is an Anachron-R build.
	X86CompilerKind = define(Spec{Key: "x86gate.compiler_kind", Command: "reddington-x86gate", Flag: "compiler-kind", Default: "auto",
		FlagOnly: "it selects what the gate compiles with",
		Help:     "auto, recompiled or original: whether the compiler program is an Anachron-R build; auto reads its hash and then its marker strings, so a wrapper script around a recompiled compiler needs recompiled"})
	// X86Runner is native or wine.
	X86Runner = define(Spec{Key: "x86gate.runner", Command: "reddington-x86gate", Flag: "runner",
		Default: "native", FlagOnly: "it selects how the gate compiles",
		Help: "native or wine"})
	// X86ObjFormat is the object format.
	X86ObjFormat = define(Spec{Key: "x86gate.obj_format", Command: "reddington-x86gate", Flag: "obj-format",
		FlagOnly: "it selects what the gate compares",
		Help:     "omf (Borland, the default) or coff (MSVC); a --compiler profile implies it"})
	// X86Compiler is the compiler profile.
	X86Compiler = define(Spec{Key: "x86gate.compiler", Command: "reddington-x86gate", Flag: "compiler",
		FlagOnly: "it selects what the gate compares",
		Help:     "compiler profile, for example msvc-7.1; checked once against the target's Rich header. Empty runs the default profile of --obj-format"})
	// X86MaxMasked is how many fixup-covered bytes a SAME may contain.
	X86MaxMasked = define(Spec{Key: "x86gate.max_masked", Command: "reddington-x86gate", Flag: "max-masked", Kind: KindInt, Default: "0",
		FlagOnly: "a gate strictness: the environment must not loosen a verdict", Help: "how many fixup-covered bytes a SAME may contain"})
	// X86MovedBlocks turns on the comparison that follows moved blocks.
	X86MovedBlocks = define(Spec{Key: "x86gate.moved_blocks", Command: "reddington-x86gate", Flag: "moved-blocks", Kind: KindBool,
		FlagOnly: "a gate strictness: the environment must not loosen a verdict",
		Help:     "compare a function that is not SAME again, following blocks a tool moved after linking; an equal one is SAME-MOVED, never SAME, and exits 4"})
	// X86SuggestSymbols prints the symbol-file entries a run was missing.
	X86SuggestSymbols = define(Spec{Key: "x86gate.suggest_symbols", Command: "reddington-x86gate", Flag: "suggest-symbols", Kind: KindBool,
		FlagOnly: "it only adds report lines",
		Help:     "after a verdict that is not SAME, print the address the target implies for each name the symbol map lacks; the verdict does not change"})
	// X86ExpectMoved lists the functions whose SAME-MOVED verdict a regress run accepts.
	X86ExpectMoved = define(Spec{Key: "x86gate.expect_moved", Command: "reddington-x86gate", Flag: "expect-moved",
		FlagOnly: "a gate strictness: the environment must not loosen a verdict",
		Help:     "regress: a file of [[moved]] name and address entries whose SAME-MOVED verdict does not make the exit code 4; needs --moved-blocks"})
	// X86FunctionsSHA pins the function list.
	X86FunctionsSHA = define(Spec{Key: "x86gate.functions_sha256", Command: "reddington-x86gate", Flag: "functions-sha256",
		FlagOnly: "a pin: it belongs to the command that verifies", Help: "pinned SHA-256 of the function list; a different file is refused"})
	// X86SymbolsSHA pins the symbol map.
	X86SymbolsSHA = define(Spec{Key: "x86gate.symbols_sha256", Command: "reddington-x86gate", Flag: "symbols-sha256",
		FlagOnly: "a pin: it belongs to the command that verifies", Help: "pinned SHA-256 of the symbol map; a different file is refused"})
	// X86StrictPaths requires pinned files to be outside the tree.
	X86StrictPaths = define(Spec{Key: "x86gate.strict_paths", Command: "reddington-x86gate", Flag: "strict-paths", Kind: KindBool,
		FlagOnly: "a gate strictness: the environment must not loosen it",
		Help:     "require the function list and symbol map to be outside the working directory"})
	// X86FlagsFromHeader takes the switch set from the source header.
	X86FlagsFromHeader = define(Spec{Key: "x86gate.flags_from_header", Command: "reddington-x86gate", Flag: "flags-from-header", Kind: KindBool, FlagOnly: "it selects what the gate compares",
		Help: "take the switch set from the source header (flags=) instead of the function list"})
	// X86SymbolsFromNames resolves fn_ and g_ names.
	X86SymbolsFromNames = define(Spec{Key: "x86gate.symbols_from_names", Command: "reddington-x86gate", Flag: "symbols-from-names", Kind: KindBool, FlagOnly: "it selects what the gate compares",
		Help: "resolve fixup targets named fn_XXXXXXXX or g_XXXXXXXX to that address"})
	// X86IncludeDirs are project include directories.
	X86IncludeDirs = define(Spec{Key: "x86gate.include_dir", Command: "reddington-x86gate", Flag: "include-dir", Kind: KindList, FlagOnly: "it selects what the gate compiles against",
		Help: "a project include directory, relative to the working tree and inside it; repeat for several"})
	// X86ImportDefs name a program's imports by ordinal.
	X86ImportDefs = define(Spec{Key: "x86gate.import_def", Command: "reddington-x86gate", Flag: "import-def", Kind: KindList, FlagOnly: "it selects what the gate resolves against",
		Help: "a .def file naming what a 32-bit program imports from one DLL by ordinal, holding only the names used; repeat for several"})
	// X86ImportLibs are import libraries.
	X86ImportLibs = define(Spec{Key: "x86gate.import_lib", Command: "reddington-x86gate", Flag: "import-lib", Kind: KindList, FlagOnly: "it selects what the gate resolves against",
		Help: "an import library (such as LIBW.LIB) that names a 16-bit program's calls into other modules; repeat for several"})
	// X86Function names one function of the list.
	X86Function = define(Spec{Key: "x86gate.function", Command: "reddington-x86gate", Flag: "function", FlagOnly: "a per-run argument",
		Help: "name of the entry in the function list"})
	// X86FlagsFile is the switch override file.
	X86FlagsFile = define(Spec{Key: "x86gate.flags_file", Command: "reddington-x86gate", Flag: "flags-file",
		Default: ".reddington/flags", FlagOnly: "it selects the switch set the gate compares",
		Help: "switch override file, used when it exists"})
	// X86Jobs is how many functions are checked at once.
	X86Jobs = define(Spec{Key: "x86gate.jobs", Command: "reddington-x86gate", Flag: "jobs", Env: "REDDINGTON_X86GATE_JOBS", Kind: KindInt,
		Default: "2", Help: "functions checked at once (1 to 4; more is cut to 4)"})
	// X86MaxRounds is how many candidates of each function the rounds try.
	X86MaxRounds = define(Spec{Key: "x86gate.max_rounds", Command: "reddington-x86gate", Flag: "max-rounds", Env: "REDDINGTON_X86GATE_MAX_ROUNDS",
		Kind: KindInt, Default: "32", Help: "the most candidates of each function to try"})
	// X86SwitchSets are the switch sets the rounds and seeds try.
	X86SwitchSets = define(Spec{Key: "x86gate.flags", Command: "reddington-x86gate", Flag: "flags", Kind: KindList,
		FlagOnly: "a switch set holds characters (a colon in /Zc:x) that a variable list would split",
		Help:     "a switch set to try; repeat for several (default: the three the list uses most)"})
	// X86IncludePrefix is the folder below include/ that holds the class headers.
	X86IncludePrefix = define(Spec{Key: "x86gate.include_prefix", Command: "reddington-x86gate", Flag: "include-prefix",
		Default: "classes", FlagOnly: "a per-run argument",
		Help: "classes: the folder below include/ that holds the class headers, so a source includes <prefix>/Name.h"})
	// X86OperatorNew are addresses of operator new the program names nowhere.
	X86OperatorNew = define(Spec{Key: "x86gate.operator_new", Command: "reddington-x86gate", Flag: "operator-new",
		Kind: KindList, FlagOnly: "a per-run argument",
		Help: "classes: the address of operator new in a program that links the run-time library statically and " +
			"exports no name for it; repeat for several. Without it no class size is read from the code"})
	// X86Classes is the methods table a classes run wrote.
	X86Classes = define(Spec{Key: "x86gate.classes", Command: "reddington-x86gate", Flag: "classes",
		FlagOnly: "a per-run argument",
		Help: "seeds: the methods.csv a classes run wrote; a getter, setter, store or constant it names is drafted " +
			"as the method's definition against the class header instead of a struct of its own"})
	// X86Tries is how long the search goes on without progress.
	X86Tries = define(Spec{Key: "x86gate.tries", Command: "reddington-x86gate", Flag: "tries", Env: "REDDINGTON_X86GATE_TRIES", Kind: KindInt,
		Default: "600", Help: "search: how many spellings in a row may bring no progress before a function is given up"})
	// X86Depth replaces the random search with every change there is, this many rewrites deep.
	X86Depth = define(Spec{Key: "x86gate.depth", Command: "reddington-x86gate", Flag: "depth", Kind: KindInt, Default: "0", FlagOnly: "a per-run argument",
		Help: "search: try every rewrite, and combinations this deep, on each draft instead of random ones; leaves out the random search, so it is refused together with a --shake above 0, given as the flag or as REDDINGTON_X86GATE_SHAKE"})
	// X86KeepMeaning limits the search to the rewrites that cannot change what a function does.
	X86KeepMeaning = define(Spec{Key: "x86gate.keep_meaning", Command: "reddington-x86gate", Flag: "keep-meaning", Kind: KindBool, FlagOnly: "a per-run mode",
		Help: "search: use only the rewrites that cannot change what a function does, and take out what a search leaves behind (x + 0, x * 1), so that the nearest spelling can be kept as a draft; the gate still judges every byte"})
	// X86Furthest is the largest distance the search starts from.
	X86Furthest = define(Spec{Key: "x86gate.furthest", Command: "reddington-x86gate", Flag: "furthest", Env: "REDDINGTON_X86GATE_FURTHEST",
		Kind: KindInt, Default: "45", Help: "search: the largest distance from the target a draft is worth searching from"})
	// X86Shake is how long the search goes on making every change in order.
	X86Shake = define(Spec{Key: "x86gate.shake", Command: "reddington-x86gate", Flag: "shake", Env: "REDDINGTON_X86GATE_SHAKE", Kind: KindInt,
		Default: "3000", Help: "search: when random changes have given up on a near miss, how many spellings in a row may bring no progress while every change is made in order; 0 leaves that out. Part of the random search, so a value above 0 from the flag or from this variable is refused together with --depth; the default is not"})
	// X86Close is the largest distance that is a near miss.
	X86Close = define(Spec{Key: "x86gate.close", Command: "reddington-x86gate", Flag: "close", Env: "REDDINGTON_X86GATE_CLOSE", Kind: KindInt,
		Default: "10", Help: "search and nearmiss: the largest distance from the target that is a near miss"})
	// X86Run is a folder that a search wrote.
	X86Run = define(Spec{Key: "x86gate.run", Command: "reddington-x86gate", Flag: "run", Kind: KindList, FlagOnly: "a per-run argument",
		Help: "nearmiss: the folder a search wrote; repeat for several"})
	// X86Drafts is the list that the first search started from.
	X86Drafts = define(Spec{Key: "x86gate.drafts", Command: "reddington-x86gate", Flag: "drafts", Kind: KindString, FlagOnly: "a per-run argument",
		Help: "nearmiss: a function list of first drafts; those of the near misses go into the new list too"})
	// X86Also names further switch sets that the search measures a function's drafts under.
	X86Also = define(Spec{Key: "x86gate.also", Command: "reddington-x86gate", Flag: "also", Kind: KindList, FlagOnly: "it depends on the program",
		Help: "search: another switch set some of the program's files were built with; a function is searched under the one its drafts come nearest with; repeat for several"})
	// X86Seed starts the random choices of the search.
	X86Seed = define(Spec{Key: "x86gate.seed", Command: "reddington-x86gate", Flag: "seed", Kind: KindInt, Default: "1", FlagOnly: "a per-run argument",
		Help: "search: starts the random choices; the same seed and drafts give the same result"})
	// X86Solved is a list of matched functions of another program.
	X86Solved = define(Spec{Key: "x86gate.solved", Command: "reddington-x86gate", Flag: "solved", Kind: KindList, FlagOnly: "a per-run argument",
		Help: "port: a function list of another program or release whose sources are tried on this one; repeat for several"})
	// X86From is the folder of another project's sources.
	X86From = define(Spec{Key: "x86gate.from", Command: "reddington-x86gate", Flag: "from", FlagOnly: "a per-run argument",
		Help: "adopt: the folder of another project's decompiled C, one function in each .c file"})
	// X86Types is the header of another project.
	X86Types = define(Spec{Key: "x86gate.types", Command: "reddington-x86gate", Flag: "types", FlagOnly: "a per-run argument",
		Help: "adopt: the header with that project's types, prototypes and globals"})
	// X86Shard is the part of the work this process does.
	X86Shard = define(Spec{Key: "x86gate.shard", Command: "reddington-x86gate", Flag: "shard", Default: "0/1", FlagOnly: "a per-run argument",
		Help: "the part of the functions this process takes, i/n with i from 0; one process compiles one file at a time"})
	// X86Ghidra is the function start list.
	X86Ghidra = define(Spec{Key: "x86gate.ghidra", Command: "reddington-x86gate", Flag: "ghidra", Env: "REDDINGTON_X86GATE_GHIDRA",
		DefaultDoc: "ghidra_functions.txt for map, none for scaffold", Help: "the function start list exported from Ghidra"})
	// X86Table is the project's table of trusted functions.
	X86Table = define(Spec{Key: "x86gate.table", Command: "reddington-x86gate", Flag: "table", Env: "REDDINGTON_X86GATE_TABLE",
		Help: "the project's table of trusted functions, tables/functions.csv"})
	// X86FunctionList is the optional list of matched functions of the table commands.
	X86FunctionList = define(Spec{Key: "x86gate.function_list", Command: "reddington-x86gate", Flag: "functions", Env: "REDDINGTON_X86GATE_FUNCTION_LIST",
		Help: "the function list of matched functions, .reddington/functions.toml"})
	// X86Root is the working tree source paths are relative to.
	X86Root = define(Spec{Key: "x86gate.root", Command: "reddington-x86gate", Flag: "root", Env: "REDDINGTON_X86GATE_ROOT", Default: ".",
		Help: "the working tree the list's source paths are relative to"})
	// X86Keep is how many neighbours similar lists.
	X86Keep = define(Spec{Key: "x86gate.keep", Command: "reddington-x86gate", Flag: "keep", Env: "REDDINGTON_X86GATE_KEEP", Kind: KindInt, Default: "3",
		Help: "how many matched functions to list per function"})
	// X86Runs makes similar report shared stretches inside functions.
	X86Runs = define(Spec{Key: "x86gate.runs", Command: "reddington-x86gate", Flag: "runs", FlagOnly: "a per-run mode", Kind: KindInt, Default: "0",
		Help: "similar: list the stretches of at least this many instructions that open functions share with others"})
	// X86Graft is where similar writes sources made of donors' sources.
	X86Graft = define(Spec{Key: "x86gate.graft", Command: "reddington-x86gate", Flag: "graft", FlagOnly: "a per-run output folder",
		Help: "similar --runs: write into this folder, for each open function, the sources of its donors under its name"})
	// X86MinScore is how close, in percent, a matched function must be for basedon to write a draft from it.
	X86MinScore = define(Spec{Key: "x86gate.min_score", Command: "reddington-x86gate", Flag: "min-score", Env: "REDDINGTON_X86GATE_MIN_SCORE", Kind: KindInt, Default: "60",
		Help: "basedon: the least score, in percent, of the matched function a draft is written from"})
	// X86Out is the output path or folder of a subcommand.
	X86Out = define(Spec{Key: "x86gate.out", Command: "reddington-x86gate", Flag: "out", FlagOnly: "a per-run output path",
		Help: "where the subcommand writes its output (a file or a new folder, see docs/X86-GATE.md)"})
	// X86Check writes nothing and reports whether files are current.
	X86Check = define(Spec{Key: "x86gate.check", Command: "reddington-x86gate", Flag: "check", Kind: KindBool, FlagOnly: "a per-run mode",
		Help: "write nothing; exit 1 when the files are not current"})
	// X86Addresses is the addresses of the program's code and data.
	X86Addresses = define(Spec{Key: "x86gate.addresses", Command: "reddington-x86gate", Flag: "addresses", FlagOnly: "a per-run argument",
		Help: "lint: the addresses of the program's code and data, LOW-HIGH in hexadecimal; no source may write one as a number"})
	// X86OnlySource checks the sources of a relink without linking.
	X86OnlySource = define(Spec{Key: "x86gate.only_src", Command: "reddington-x86gate", Flag: "only-src", Kind: KindBool,
		FlagOnly: "a per-run mode", Help: "relink: check the sources against the program without linking"})
	// X86NoSource links the original alone.
	X86NoSource = define(Spec{Key: "x86gate.no_src", Command: "reddington-x86gate", Flag: "none", Kind: KindBool,
		FlagOnly: "a per-run mode", Help: "relink: link with no source at all, to check the link itself"})
	// X86WithLibrary takes the run-time library from the compiler's own files.
	X86WithLibrary = define(Spec{Key: "x86gate.from_library", Command: "reddington-x86gate", Flag: "from-library", Kind: KindBool,
		FlagOnly: "a per-run mode", Help: "relink: take the run-time library from the compiler's files, not from the program"})
	// X86VerifyFormat checks a symbol file as text.
	X86VerifyFormat = define(Spec{Key: "x86gate.verify_format", Command: "reddington-x86gate", Flag: "verify-format", Kind: KindBool,
		FlagOnly: "a per-run mode", Help: "symbols: check the file named by --out as text and print its SHA-256; needs no program"})
	// X86Report is an extra report file.
	X86Report = define(Spec{Key: "x86gate.report", Command: "reddington-x86gate", Flag: "report", FlagOnly: "a per-run output path",
		Help: "also write the report to this file"})
	// X86FromZero starts a stitch from a zero-filled image.
	X86FromZero = define(Spec{Key: "x86gate.from_zero", Command: "reddington-x86gate", Flag: "from-zero", Kind: KindBool, FlagOnly: "a per-run mode",
		Help: "start from an image whose function ranges are zero-filled"})
	// X86JSON writes a machine-readable report.
	X86JSON = define(Spec{Key: "x86gate.json", Command: "reddington-x86gate", Flag: "json", Kind: KindBool, FlagOnly: "a per-run mode",
		Help: "write a machine-readable report instead of one line per function"})
	// X86CSV writes the gate table.
	X86CSV = define(Spec{Key: "x86gate.csv", Command: "reddington-x86gate", Flag: "csv", FlagOnly: "a per-run output path",
		Help: "also write the gate table, for a repository's progress page"})
	// X86Scores writes the score table.
	X86Scores = define(Spec{Key: "x86gate.scores", Command: "reddington-x86gate", Flag: "scores", FlagOnly: "a per-run output path",
		Help: "also record each function's score in this table (tables/scores.csv), and the hand-written sign of each assembly source in asm.csv beside it"})
	// X86FailsCSV writes the table of the functions that do not pass.
	X86FailsCSV = define(Spec{Key: "x86gate.fails_csv", Command: "reddington-x86gate", Flag: "fails-csv", FlagOnly: "a per-run output path",
		Help: "also write the listed functions that do not pass (tables/check_fail.csv, which the progress figures read)"})
	// X86InlineCSV writes the inline functions table.
	X86InlineCSV = define(Spec{Key: "x86gate.inline_csv", Command: "reddington-x86gate", Flag: "inline-csv", FlagOnly: "a per-run output path",
		Help: "also write the inline functions the compiler wrote that SAME functions proved equal to the target"})
	// X86Round picks the candidate round the seeds write.
	X86Round = define(Spec{Key: "x86gate.round", Command: "reddington-x86gate", Flag: "round", Kind: KindInt, Default: "0", FlagOnly: "a per-run argument",
		Help: "which candidate of each function to write, from 0"})
	// X86WithMatched also proposes for matched functions.
	X86WithMatched = define(Spec{Key: "x86gate.with_matched", Command: "reddington-x86gate", Flag: "with-matched", Kind: KindBool,
		FlagOnly: "a per-run mode", Help: "propose for matched functions too (to measure the generator)"})
	// X86Lift adds the lifter's candidates to the rounds and seeds.
	X86Lift = define(Spec{Key: "x86gate.lift", Command: "reddington-x86gate", Flag: "lift", Kind: KindBool,
		FlagOnly: "a per-run mode", Help: "also lift whole functions to candidate source (branches, calls, locals); use with a larger --max-rounds"})
	// X86Into is the folder rounds copies accepted sources to.
	X86Into = define(Spec{Key: "x86gate.into", Command: "reddington-x86gate", Flag: "into", FlagOnly: "a per-run argument",
		Help: "a project's source folder to copy the accepted sources into; a file there is never replaced"})
	// X86Candidate names the sources keep, score and diff read: a source, or a folder of sources.
	X86Candidate = define(Spec{Key: "x86gate.candidate", Command: "reddington-x86gate", Flag: "candidate", Kind: KindList,
		FlagOnly: "a per-run argument", Help: "keep, score, diff, cleanups, unjump: a source, or a folder of sources, each headed with the function it describes; repeat for several"})
	// X86AddSymbols lets keep add to the symbol map the names it can prove.
	X86AddSymbols = define(Spec{Key: "x86gate.add_symbols", Command: "reddington-x86gate", Flag: "add-symbols", Kind: KindBool,
		FlagOnly: "it writes a file of the project",
		Help:     "keep: add to --symbols the names a library (--lib) or another matched source proves, where the target agrees"})
	// X86Note is what an attempt that still differs says on its OPEN line.
	X86Note = define(Spec{Key: "x86gate.note", Command: "reddington-x86gate", Flag: "note", FlagOnly: "a per-run argument",
		Help: "keep: what still differs, written on the OPEN line of a source that does not match"})
	// X86Learn names folders of matched sources whose declarations are used.
	X86Learn = define(Spec{Key: "x86gate.learn", Command: "reddington-x86gate", Flag: "learn", Kind: KindList, FlagOnly: "it depends on the program",
		Help: "search, adopt, draft, shapes: a folder of the project's sources; what its MATCH files and headers declare is used; repeat for several"})
	// X86DraftUnknown lets adopt write functions that it cannot write honestly.
	X86DraftUnknown = define(Spec{Key: "x86gate.draft_unknown", Command: "reddington-x86gate", Flag: "draft-unknown", Kind: KindBool,
		FlagOnly: "an approximated draft is asked for by hand",
		Help:     "adopt: also write functions that read values the decompiler has no source for, marked approximated, which keep refuses"})
	// X86SweepDrafts names the drafts sweep starts from.
	X86SweepDrafts = define(Spec{Key: "x86gate.sweep_drafts", Command: "reddington-x86gate", Flag: "drafts", Kind: KindList,
		FlagOnly: "a per-run argument", Help: "sweep: a folder of drafts, each headed with its function, to start from; repeat for several"})
	// X86Passes is how many rounds sweep makes.
	X86Passes = define(Spec{Key: "x86gate.passes", Command: "reddington-x86gate", Flag: "passes", Kind: KindInt, Default: "1",
		FlagOnly: "a per-run argument", Help: "sweep: the most rounds, each with its own seed; it stops when a round writes nothing"})
	// X86AnyMeaning lets sweep search with every rewrite.
	X86AnyMeaning = define(Spec{Key: "x86gate.any_meaning", Command: "reddington-x86gate", Flag: "any-meaning", Kind: KindBool,
		FlagOnly: "a mode of one run",
		Help:     "sweep: search with every rewrite from the start, run all the passes and name the near misses"})
	// X86LearnedHeader is the header of the project that sweep adds learned declarations to.
	X86LearnedHeader = define(Spec{Key: "x86gate.learned_header", Command: "reddington-x86gate", Flag: "learned-header",
		Kind: KindString, FlagOnly: "a run that writes into a header of the project is asked for by hand",
		Help: "sweep: the header, inside the project, given each declaration of --learn that every matched function using it is still SAME with"})
	// X86Floor is how much of the target a first kept attempt must have right.
	X86Floor = define(Spec{Key: "x86gate.floor", Command: "reddington-x86gate", Flag: "floor", Kind: KindInt, Default: "10",
		FlagOnly: "a floor is given by hand for one run, so no other run takes it up",
		Help:     "keep: the percent of the target's bytes a first attempt needs right (10, the least there is, to 100)"})
	// X86NameList and the four settings after it are the arguments of name.
	X86NameList = define(Spec{Key: "x86gate.name_list", Command: "reddington-x86gate", Flag: "list", Kind: KindBool,
		FlagOnly: "a per-run mode", Help: "name: print the guessed names of the sources under --src (default src)"})
	X86NameSource = define(Spec{Key: "x86gate.name_source", Command: "reddington-x86gate", Flag: "source", FlagOnly: "a per-run argument",
		Help: "name: the source whose function is named"})
	X86NameAs = define(Spec{Key: "x86gate.name_as", Command: "reddington-x86gate", Flag: "as", FlagOnly: "a per-run argument",
		Help: "name: the guessed name"})
	X86NameFrom = define(Spec{Key: "x86gate.name_from", Command: "reddington-x86gate", Flag: "from", FlagOnly: "a per-run argument",
		Help: "name: where the name came from: EXE, TRACE or GUESS"})
	X86NameConfidence = define(Spec{Key: "x86gate.name_confidence", Command: "reddington-x86gate", Flag: "confidence",
		FlagOnly: "a per-run argument", Help: "name: how sure the name is: high, medium or low"})
	X86NameAddress = define(Spec{Key: "x86gate.name_address", Command: "reddington-x86gate", Flag: "address",
		FlagOnly: "a per-run argument", Help: "name: the function's address, for a source with several functions"})
	// X86Twins adds the twin passes to the rounds.
	X86Twins = define(Spec{Key: "x86gate.twins", Command: "reddington-x86gate", Flag: "twins", Kind: KindBool,
		FlagOnly: "a per-run mode", Help: "after the seed rounds, rewrite matched sources onto functions whose code differs only in addresses, until none is new"})
	// X86Retarget also proposes matched sources for functions that differ in offsets and sizes.
	X86Retarget = define(Spec{Key: "x86gate.retarget", Command: "reddington-x86gate", Flag: "retarget", Kind: KindBool,
		FlagOnly: "a per-run mode", Help: "twins: also move a matched source onto functions with its instructions but other offsets and sizes"})
	// X86Donors are other projects whose matched sources the twin passes also use.
	X86Donors = define(Spec{Key: "x86gate.donor", Command: "reddington-x86gate", Flag: "donor", Kind: KindList,
		FlagOnly: "a per-run argument", Help: "another project's matched functions for twins and the twin passes of rounds, as PROJECTDIR=TARGET; repeatable; rounds then implies --twins"})
	// X86Dir is the program's folder.
	X86Dir = define(Spec{Key: "x86gate.dir", Command: "reddington-x86gate", Flag: "dir", FlagOnly: "a per-run argument",
		Help: "the program's folder, as installed (read only)"})
	// X86Segment is the code segment libmatch searches in a 16-bit program.
	X86Segment = define(Spec{Key: "x86gate.segment", Command: "reddington-x86gate", Flag: "segment", Kind: KindInt, Default: "0",
		FlagOnly: "a per-run argument", Help: "the number of the code segment to search"})
	// X86Lib is an OMF library libmap reads.
	X86Lib = define(Spec{Key: "x86gate.lib", Command: "reddington-x86gate", Flag: "lib", Kind: KindList, FlagOnly: "a per-run argument",
		Help: "a library; give it once per library (COFF archives or OMF libraries; for a 16-bit program, OMF)"})
	// X86Label is the word libmatch uses for the library in its last line.
	X86Label = define(Spec{Key: "x86gate.label", Command: "reddington-x86gate", Flag: "label", Default: "run-time library",
		FlagOnly: "a per-run argument", Help: "libmatch: what the library is called in the summary line, such as MFC"})
	// X86Write is the table libmatch writes.
	X86Write = define(Spec{Key: "x86gate.write", Command: "reddington-x86gate", Flag: "write", FlagOnly: "a per-run output path",
		Help: "libmatch: write the table of address,name here"})
	// X86CheckTable is the table libmatch checks its result against.
	X86CheckTable = define(Spec{Key: "x86gate.check_table", Command: "reddington-x86gate", Flag: "check", FlagOnly: "a per-run argument",
		Help: "libmatch: check that every function found is a row of this table (address,name) at the same address with the same name; rows only the table has are allowed. Prints OK or DIFFERENT; exit 0, 1, or 2 when an input cannot be read"})
	// X86WriteStore is the directory libmatch writes signature stores to.
	X86WriteStore = define(Spec{Key: "x86gate.write_store", Command: "reddington-x86gate", Flag: "write-store",
		FlagOnly: "a per-run output path",
		Help:     "libmatch: write the signature store of each library into this directory (names, lengths, relocation positions and hashes, no bytes); no target is needed"})
	// X86Stores is the directory identify and survey read signature stores from.
	X86Stores = define(Spec{Key: "x86gate.stores", Command: "reddington-x86gate", Flag: "stores", Default: "signatures",
		FlagOnly: "a per-run argument",
		Help:     "identify, survey: the directory of signature stores, one directory per toolset; unset, also tried beside the program"})
	// X86CheckKind filters the table libmatch checks against.
	X86CheckKind = define(Spec{Key: "x86gate.check_kind", Command: "reddington-x86gate", Flag: "check-kind", FlagOnly: "a per-run argument",
		Help: "libmatch --check: keep only the rows of the table whose kind column is this, such as function"})
	// X86Callees turns on the second pass of libmatch.
	X86Callees = define(Spec{Key: "x86gate.callees", Command: "reddington-x86gate", Flag: "callees", Kind: KindBool,
		FlagOnly: "a per-run mode", Help: "libmatch: also name the functions below the 8-byte floor that a named library function calls"})
	// X86RTL is the run-time library symbol table of map.
	X86RTL = define(Spec{Key: "x86gate.rtl", Command: "reddington-x86gate", Flag: "rtl", FlagOnly: "a per-run argument",
		Help: "optional tables/rtl_symbols.csv: address,name of the run-time library's functions"})
	// X86Candidates is the candidates table of map.
	X86Candidates = define(Spec{Key: "x86gate.candidates", Command: "reddington-x86gate", Flag: "candidates", FlagOnly: "a per-run output path",
		Default: "tables/candidates.csv", Help: "the table of candidates"})
	// X86Matched are the lists of matched functions the open list leaves out.
	X86Matched = define(Spec{Key: "x86gate.matched", Command: "reddington-x86gate", Flag: "matched", Kind: KindList,
		FlagOnly: "a per-run argument", Help: "open: a function list of matched functions to leave out, such as .reddington/functions.toml; repeat for several"})
	// X86Src is the folder whose MATCH header lines name matched functions.
	X86Src = define(Spec{Key: "x86gate.src", Command: "reddington-x86gate", Flag: "src", FlagOnly: "a per-run argument",
		Help: "open: a source folder whose MATCH header lines (// 0x00401234 MATCH) name matched functions to leave out"})
	// X86OpenEnd is the end of the code.
	X86OpenEnd = define(Spec{Key: "x86gate.end", Command: "reddington-x86gate", Flag: "end", FlagOnly: "a per-run argument",
		Help: "open: the address just past the code, 0x...; it bounds the last gap (default: code_end of the record)"})
	// X86OpenLast lists the functions that go last.
	X86OpenLast = define(Spec{Key: "x86gate.last", Command: "reddington-x86gate", Flag: "last", FlagOnly: "a per-run argument",
		Help: "open: a file of addresses (0x... first on a line, or a CSV with an address column) to list after all others"})
	// X86OpenLastNote is the comment above the entries that go last.
	X86OpenLastNote = define(Spec{Key: "x86gate.last_note", Command: "reddington-x86gate", Flag: "last-note", FlagOnly: "a per-run argument",
		Help: "open: a file with the comment to put above the first of the --last entries; {count} and {bytes} are filled in"})
	// X86OpenHeader is the comment that opens the open list.
	X86OpenHeader = define(Spec{Key: "x86gate.header", Command: "reddington-x86gate", Flag: "header", FlagOnly: "a per-run argument",
		Help: "open: a file with the comment that opens the list (default: a line naming this command)"})
	// X86OpenSourceDir is the folder of a 16-bit program's sources.
	X86OpenSourceDir = define(Spec{Key: "x86gate.source_dir", Command: "reddington-x86gate", Flag: "source-dir", FlagOnly: "a per-run argument",
		Help: "open: for a 16-bit program, the repository folder its sources go in, such as src/simantw (default: src)"})
	// X86Record is the scaffold record the open list reads its prefix and code end from.
	X86Record = define(Spec{Key: "x86gate.record", Command: "reddington-x86gate", Flag: "record", Default: ".reddington/scaffold.toml",
		FlagOnly: "a per-run argument", Help: "open: the scaffold record to read prefix and code_end from, when the flags are not given"})
	// X86FindParents marks the compiler-written funclets of the open list with their parent function.
	X86FindParents = define(Spec{Key: "x86gate.find_parents", Command: "reddington-x86gate", Flag: "find-parents", Kind: KindBool,
		FlagOnly: "a per-run mode", Help: "open: read --target and mark each exception unwind funclet as matched with its parent function (lease = with-parent); nothing is left out of the list"})
	// X86KeepMarks keeps the with-parent marks of the open list on disk.
	X86KeepMarks = define(Spec{Key: "x86gate.keep_marks", Command: "reddington-x86gate", Flag: "keep-marks", Kind: KindBool,
		FlagOnly: "a per-run mode", Help: "open: take the lease = with-parent marks from the file on disk instead of reading the program, so a check needs no program"})
	// X86OpenDrafted lists only the functions that have a source.
	X86OpenDrafted = define(Spec{Key: "x86gate.open_drafted", Command: "reddington-x86gate", Flag: "drafted", Kind: KindBool,
		FlagOnly: "a per-run mode", Help: "open: a 16-bit program: list only the functions that have a source already, with its header's switches"})
	// X86SystemHeader are the system headers a draft may include.
	X86SystemHeader = define(Spec{Key: "x86gate.system_header", Command: "reddington-x86gate", Flag: "system-header", Kind: KindList,
		FlagOnly: "a per-run argument", Help: "adopt of a 16-bit program: a system header of the compiler's time, such as WINDOWS.H; a draft calls what it declares by its own name and includes it; repeatable"})
	// X86DraftDirs are further folders of drafts for the search.
	X86DraftDirs = define(Spec{Key: "x86gate.draft_dirs", Command: "reddington-x86gate", Flag: "draft-dir", Kind: KindList,
		FlagOnly: "a per-run argument", Help: "search: a folder whose NAME.c is a further draft of the listed function NAME; repeatable"})
	// X86Hold names address ranges that are not worked on.
	X86Hold = define(Spec{Key: "x86gate.hold", Command: "reddington-x86gate", Flag: "hold", Kind: KindList, FlagOnly: "a per-run argument",
		Help: "search and rounds: LOW-HIGH, hexadecimal addresses from LOW up to, not including, HIGH that are not worked on; " +
			"repeatable"})
	// X86Refresh refreshes a scaffolded project.
	X86Refresh = define(Spec{Key: "x86gate.refresh", Command: "reddington-x86gate", Flag: "refresh", FlagOnly: "a per-run argument",
		Help: "a scaffolded project: write the template's own files again from its record"})
	// X86ExeName is the program's file name.
	X86ExeName = define(Spec{Key: "x86gate.exe_name", Command: "reddington-x86gate", Flag: "exe-name", FlagOnly: "a per-run argument",
		Help: "the program's file name as it is shipped (default: the --target file's name)"})
)

// Settings of reddington-x86gate scaffold: the facts about the project and who hosts it.
var (
	// ScaffoldID is the repository name.
	ScaffoldID = define(Spec{Key: "scaffold.id", Command: "reddington-x86gate", Flag: "id", FlagOnly: "a per-run argument",
		Help: "repository name, for example simant-decomp"})
	// ScaffoldTitle is the program's name.
	ScaffoldTitle = define(Spec{Key: "scaffold.title", Command: "reddington-x86gate", Flag: "title", FlagOnly: "a per-run argument",
		Help: "the program's name"})
	// ScaffoldPublisher is the program's publisher.
	ScaffoldPublisher = define(Spec{Key: "scaffold.publisher", Command: "reddington-x86gate", Flag: "publisher", Env: "REDDINGTON_SCAFFOLD_PUBLISHER",
		Help: "the program's publisher"})
	// ScaffoldBuild is the build of the program.
	ScaffoldBuild = define(Spec{Key: "scaffold.build", Command: "reddington-x86gate", Flag: "build", Env: "REDDINGTON_SCAFFOLD_BUILD",
		Default: "Win95 build", Help: "which build of the program"})
	// ScaffoldRights is who holds the rights.
	ScaffoldRights = define(Spec{Key: "scaffold.rights", Command: "reddington-x86gate", Flag: "rights", Env: "REDDINGTON_SCAFFOLD_RIGHTS",
		Help: "who holds the rights, for the disclaimer (default: the publisher)"})
	// ScaffoldOwner is the account that hosts the repository.
	ScaffoldOwner = define(Spec{Key: "scaffold.owner", Command: "reddington-x86gate", Flag: "owner", Env: "REDDINGTON_SCAFFOLD_OWNER",
		Help: "the account that hosts the repository, for links"})
	// ScaffoldPrefix is the source file prefix.
	ScaffoldPrefix = define(Spec{Key: "scaffold.prefix", Command: "reddington-x86gate", Flag: "prefix", Env: "REDDINGTON_SCAFFOLD_PREFIX",
		Help: "source file prefix: src/<prefix>_<address>.cpp"})
	// ScaffoldPrograms are the repository's other game programs.
	ScaffoldPrograms = define(Spec{Key: "scaffold.program", Command: "reddington-x86gate", Flag: "program", Kind: KindList,
		FlagOnly: "a per-run argument", Help: "another program of the repository, as EXE,title=TITLE,prefix=P,compiler=ID," +
			"ghidra=LIST with optional flags=SWITCHES and name=NAME (its file name, or its path below the program's folder " +
			"as a survey writes it); its files go below targets/VERSION/P/; repeat for several"})
	// ScaffoldMigrate moves a repository into the version folders.
	ScaffoldMigrate = define(Spec{Key: "scaffold.migrate", Command: "reddington-x86gate", Flag: "migrate",
		FlagOnly: "a per-run argument", Help: "a repository that keeps its files at the top: move them into the version " +
			"folders and leave the changes uncommitted"})
	// ScaffoldAdd adds programs to a repository that has versions.
	ScaffoldAdd = define(Spec{Key: "scaffold.add", Command: "reddington-x86gate", Flag: "add", FlagOnly: "a per-run argument",
		Help: "a repository with versions: add each --program to the version --game-version names"})
	// ScaffoldGameVersion names the version's folder.
	ScaffoldGameVersion = define(Spec{Key: "scaffold.game_version", Command: "reddington-x86gate", Flag: "game-version",
		FlagOnly: "a per-run argument", Help: "the release the programs belong to, which names its folder below " +
			"targets/"})
	// ScaffoldGameVersionTitle is the version's title on the page.
	ScaffoldGameVersionTitle = define(Spec{Key: "scaffold.game_version_title", Command: "reddington-x86gate",
		Flag: "game-version-title", FlagOnly: "a per-run argument", Help: "the version's title on the page"})
	// ScaffoldFlags are the starting compiler switches.
	ScaffoldFlags = define(Spec{Key: "scaffold.flags", Command: "reddington-x86gate", Flag: "flags", Env: "REDDINGTON_SCAFFOLD_FLAGS",
		DefaultDoc: "the family's starting switches", Help: "compiler switches"})
)
