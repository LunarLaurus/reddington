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
