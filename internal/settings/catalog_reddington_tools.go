package settings

// Settings of reddington-tools, the native form of the tools every decompilation project used to carry as Python scripts.
var (
	// ToolsStaged limits public-check to the files changed in the index.
	ToolsStaged = define(Spec{Key: "tools.staged", Command: "reddington-tools", Flag: "staged", Kind: KindBool, FlagOnly: "a per-run mode",
		Help: "public-check: check only the files changed in the index (the pre-commit hook)"})
	// ToolsHistory makes public-check read every blob and commit message of every ref.
	ToolsHistory = define(Spec{Key: "tools.history", Command: "reddington-tools", Flag: "history", Kind: KindBool, FlagOnly: "a per-run mode",
		Help: "public-check: check every blob and commit message on every ref, and list the names and addresses in the history"})
	// ToolsDir makes public-check read a folder outside the repository.
	ToolsDir = define(Spec{Key: "tools.dir", Command: "reddington-tools", Flag: "dir", FlagOnly: "a per-run argument",
		Help: "public-check: check a folder outside this repository, before importing it"})
	// ToolsRepo is the repository the git modes of public-check run on.
	ToolsRepo = define(Spec{Key: "tools.repo", Command: "reddington-tools", Flag: "repo", FlagOnly: "a per-run argument",
		Help: "public-check: run the git modes on this repository instead of the current one"})
)

// ToolsSkipRefresh turns off the refresh of a project's template files after an update.
var ToolsSkipRefresh = define(Spec{Key: "tools.skip_refresh", Command: "reddington", Env: "REDDINGTON_SKIP_REFRESH", Kind: KindBool,
	Help: "do not refresh a scaffolded project's template files on the first run of a new version"})

// Settings of reddington-tools function-list.
var (
	// ToolsWrite makes function-list write the list.
	ToolsWrite = define(Spec{Key: "tools.write", Command: "reddington-tools", Flag: "write", Kind: KindBool, FlagOnly: "a per-run mode",
		Help: "function-list: write the list"})
	// ToolsCheck makes function-list compare the list with the headers.
	ToolsCheck = define(Spec{Key: "tools.check", Command: "reddington-tools", Flag: "check", Kind: KindBool, FlagOnly: "a per-run mode",
		Help: "function-list: exit 1 if the list differs from what the headers say (CI runs this)"})
	// ToolsSHA256 makes function-list print the hash of the list.
	ToolsSHA256 = define(Spec{Key: "tools.sha256", Command: "reddington-tools", Flag: "sha256", Kind: KindBool, FlagOnly: "a per-run mode",
		Help: "function-list: print the SHA-256 of the list, the value to give reddington-x86gate --functions-sha256 by hand"})
	// ToolsSrc is the folder of the sources.
	ToolsSrc = define(Spec{Key: "tools.src", Command: "reddington-tools", Flag: "src", FlagOnly: "a per-run argument",
		Help: "function-list: the folder of the sources (default: src in the repository)"})
	// ToolsOut is the list the command writes or checks.
	ToolsOut = define(Spec{Key: "tools.out", Command: "reddington-tools", Flag: "out", FlagOnly: "a per-run output path",
		Help: "function-list: the list (default: .reddington/functions.toml in the repository)"})
	// ToolsPrefix is the project's file prefix.
	ToolsPrefix = define(Spec{Key: "tools.prefix", Command: "reddington-tools", Flag: "prefix", FlagOnly: "a per-run argument",
		Help: "function-list: the project's file prefix, the tl of tl_00401000.cpp (default: prefix in .reddington/scaffold.toml)"})
	// ToolsSymbol picks the rule that names a function's symbol.
	ToolsSymbol = define(Spec{Key: "tools.symbol", Command: "reddington-tools", Flag: "symbol", Default: "source",
		FlagOnly: "a per-run argument",
		Help:     "function-list: source (name fn_ADDRESS only when the source mentions it) or multi (always, except for a function of a file with several functions whose source does not mention it)"})
)

// Settings of reddington-tools publish-pages.
var (
	// ToolsSite is the folder publish-pages publishes.
	ToolsSite = define(Spec{Key: "tools.site", Command: "reddington-tools", Flag: "site", FlagOnly: "a per-run argument",
		Help: "publish-pages: the folder to publish (default: site in the repository)"})
	// ToolsPagesRepo is the source repository of publish-pages.
	ToolsPagesRepo = define(Spec{Key: "tools.pages_repo", Command: "reddington-tools", Flag: "repo", FlagOnly: "a per-run argument",
		Help: "publish-pages: the source repository, whose origin and git identity are used (default: the current one)"})
	// ToolsRemote is where publish-pages publishes.
	ToolsRemote = define(Spec{Key: "tools.remote", Command: "reddington-tools", Flag: "remote", FlagOnly: "a per-run argument",
		Help: "publish-pages: the URL or path of the repository to publish to (default: the origin of the source repository)"})
	// ToolsBranch is the branch publish-pages publishes on.
	ToolsBranch = define(Spec{Key: "tools.branch", Command: "reddington-tools", Flag: "branch", Default: "gh-pages", FlagOnly: "a per-run argument",
		Help: "publish-pages: the branch to publish on"})
	// ToolsMessage is the commit message of a publication.
	ToolsMessage = define(Spec{Key: "tools.message", Command: "reddington-tools", Flag: "message", Default: "chore: update progress data",
		FlagOnly: "a per-run argument", Help: "publish-pages: the commit message"})
	// ToolsPush makes publish-pages commit and push.
	ToolsPush = define(Spec{Key: "tools.push", Command: "reddington-tools", Flag: "push", Kind: KindBool, FlagOnly: "an explicit opt-in: nothing may be published by default",
		Help: "publish-pages: commit and push; without it nothing leaves this machine"})
)

// Settings of the list of a 16-bit program, a mode of reddington-tools function-list.
var (
	// ToolsModule makes function-list write the list of a 16-bit program.
	ToolsModule = define(Spec{Key: "tools.module", Command: "reddington-tools", Flag: "module", FlagOnly: "a per-run argument",
		Help: "function-list: write the list of this program of .reddington/modules.toml (SIMANTW.EXE), from its sources, as segment:offset sorted by segment and offset; the default list is functions_NAME.toml"})
	// ToolsOpen makes function-list list the open functions.
	ToolsOpen = define(Spec{Key: "tools.open", Command: "reddington-tools", Flag: "open", Kind: KindBool, FlagOnly: "a per-run mode",
		Help: "function-list: list the OPEN functions in place of the matched ones, for regress to score; needs --out"})
	// ToolsCompiler is the compiler profile the list's banner names.
	ToolsCompiler = define(Spec{Key: "tools.compiler", Command: "reddington-tools", Flag: "compiler", FlagOnly: "a per-run argument",
		Help: "function-list --module: the compiler profile the banner names (default: compiler of the module)"})
	// ToolsSymbolsFile is the symbol file the list's banner names.
	ToolsSymbolsFile = define(Spec{Key: "tools.symbols_file", Command: "reddington-tools", Flag: "symbols-file", FlagOnly: "a per-run argument",
		Help: "function-list --module: the symbol file the banner names (default: orig/NAME.SYM)"})
)

// Settings of reddington-tools progress.
var (
	// ToolsGhidra is the list of function starts.
	ToolsGhidra = define(Spec{Key: "tools.ghidra", Command: "reddington-tools", Flag: "ghidra", FlagOnly: "a per-run argument",
		Help: "progress: the function start list exported from Ghidra (default: ghidra_functions.txt in the repository); another list belongs to another exe, so the tables do not apply"})
	// ToolsMainLine picks how the main line counts.
	ToolsMainLine = define(Spec{Key: "tools.main_line", Command: "reddington-tools", Flag: "main-line", FlagOnly: "a per-run argument",
		Help: "progress: carve, the default (take out the run-time library functions the tables name, the scaffold's way) or union (count over the function starts of Ghidra and the tables together); default: main_line in .reddington/scaffold.toml"})
	// ToolsLibraryStart is the first address of the run-time library.
	ToolsLibraryStart = define(Spec{Key: "tools.library_start", Command: "reddington-tools", Flag: "library-start", FlagOnly: "a per-run argument",
		Help: "progress: the first run-time library address, in hex (default: code_end in .reddington/scaffold.toml)"})
	// ToolsLibraryEnd is the end of the run-time library.
	ToolsLibraryEnd = define(Spec{Key: "tools.library_end", Command: "reddington-tools", Flag: "library-end", FlagOnly: "a per-run argument",
		Help: "progress: the last run-time library address, in hex; function starts after it are import thunks (default: the library start)"})
	// ToolsTables is the folder of the tables.
	ToolsTables = define(Spec{Key: "tools.tables", Command: "reddington-tools", Flag: "tables", FlagOnly: "a per-run argument",
		Help: "progress: the folder with functions.csv and the others (default: tables in the repository; none when --ghidra is given)"})
	// ToolsQueue is the work queue.
	ToolsQueue = define(Spec{Key: "tools.queue", Command: "reddington-tools", Flag: "queue", FlagOnly: "a per-run argument",
		Help: "progress: the work queue of the project's next tool (default: queue.csv in the tables folder)"})
	// ToolsStatus is the STATUS.md to check.
	ToolsStatus = define(Spec{Key: "tools.status", Command: "reddington-tools", Flag: "status", FlagOnly: "a per-run argument",
		Help: "progress: the STATUS.md to check against the computed numbers"})
	// ToolsJSON prints the summary as JSON.
	ToolsJSON = define(Spec{Key: "tools.json", Command: "reddington-tools", Flag: "json", Kind: KindBool, FlagOnly: "a per-run mode",
		Help: "progress: print the summary as JSON"})
	// ToolsOutput is the public report.
	ToolsOutput = define(Spec{Key: "tools.output", Command: "reddington-tools", Flag: "output", FlagOnly: "a per-run output path",
		Help: "progress: write the public progress report (JSON) here; nothing is written when there are problems"})
	// ToolsCommit is the commit id of the report.
	ToolsCommit = define(Spec{Key: "tools.commit", Command: "reddington-tools", Flag: "commit", FlagOnly: "a per-run argument",
		Help: "progress: the commit id for the report (default: git HEAD)"})
	// ToolsGenerated is the time stamp of the report.
	ToolsGenerated = define(Spec{Key: "tools.generated", Command: "reddington-tools", Flag: "generated", FlagOnly: "a per-run argument",
		Help: "progress: the time stamp for the report (default: now, UTC)"})
)
