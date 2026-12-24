package settings

// Settings of reddington-landing, which puts fleet matches that Reddington proved SAME onto a decomp project's main branch.
// Nothing about one deployment is built in: the project, the forge, the bot and every path are the operator's. The forge
// token is never a setting; a setting only names where it lives.
var (
	// LandingBatch is the output folder of `reddington-x86gate rounds`.
	LandingBatch = define(Spec{Key: "landing.batch", Command: "reddington-landing", Flag: "batch", FlagOnly: "a per-run argument",
		Help: "the output folder of reddington-x86gate rounds: accepted.csv and accepted/ (required)"})
	// LandingReleaseTag names the release that proved the batch.
	LandingReleaseTag = define(Spec{Key: "landing.release_tag", Command: "reddington-landing", Flag: "release-tag", FlagOnly: "a per-run argument",
		Help: "the Reddington release whose gate proved the batch, cited in the pull request (required)"})
	// LandingReal opts in to every effect outside the working copy.
	LandingReal = define(Spec{Key: "landing.real", Command: "reddington-landing", Flag: "real", Kind: KindBool,
		FlagOnly: "an explicit opt-in: the environment must never switch on a real landing",
		Help:     "push the branch, open the pull request, merge it when the check is green and record refusals; without it the run stops after the local check"})

	// LandingRetryRefused takes units again that the ledger holds as refused.
	LandingRetryRefused = define(Spec{Key: "landing.retry_refused", Command: "reddington-landing", Flag: "retry-refused", Kind: KindBool,
		FlagOnly: "an explicit opt-in: a variable left set in the environment must never bring the refused units back",
		Help:     "plan units again whose functions the ledger holds as refused for this config hash; by default a real run skips them"})

	// LandingProject is the project's public id.
	LandingProject = define(Spec{Key: "landing.project", Command: "reddington-landing", Flag: "project", Env: "REDDINGTON_LANDING_PROJECT",
		Help: "the project's public id, as the coordinator knows it (required)"})
	// LandingRepo is the project's repository on the forge.
	LandingRepo = define(Spec{Key: "landing.repo", Command: "reddington-landing", Flag: "repo", Env: "REDDINGTON_LANDING_REPO",
		Help: "the project's repository on the forge as owner/repo (required)"})
	// LandingRemote is the clone URL.
	LandingRemote = define(Spec{Key: "landing.remote", Command: "reddington-landing", Flag: "remote", Env: "REDDINGTON_LANDING_REMOTE",
		Help: "the clone URL or path of the project's repository; it may not carry credentials (required)"})
	// LandingBase is the branch landings are made against.
	LandingBase = define(Spec{Key: "landing.base", Command: "reddington-landing", Flag: "base", Env: "REDDINGTON_LANDING_BASE",
		Default: "main", Help: "the branch the pull request is made against"})
	// LandingWorkdir is the bot's own working copy.
	LandingWorkdir = define(Spec{Key: "landing.workdir", Command: "reddington-landing", Flag: "workdir", Env: "REDDINGTON_LANDING_WORKDIR",
		Help: "the bot's own working copy: an absent or empty directory, or the clone an earlier run made; it is reset on every run (required)"})
	// LandingSrcDir is the directory of the project's sources.
	LandingSrcDir = define(Spec{Key: "landing.src_dir", Command: "reddington-landing", Flag: "src-dir", Env: "REDDINGTON_LANDING_SRC_DIR",
		Default: "src", Help: "the directory of the project's sources, relative to the repository"})
	// LandingFunctionsFile is the generated function list.
	LandingFunctionsFile = define(Spec{Key: "landing.functions_file", Command: "reddington-landing", Flag: "functions-file",
		Env: "REDDINGTON_LANDING_FUNCTIONS_FILE", Default: ".reddington/functions.toml",
		Help: "the project's matched function list, which landed functions are checked against"})
	// LandingOpenFile is the open list.
	LandingOpenFile = define(Spec{Key: "landing.open_file", Command: "reddington-landing", Flag: "open-file",
		Env: "REDDINGTON_LANDING_OPEN_FILE", Default: ".reddington/open.toml",
		Help: "the project's open list, whose gaps say what follows each landed function"})
	// LandingSymbolsFile is the project's symbol map.
	LandingSymbolsFile = define(Spec{Key: "landing.symbols_file", Command: "reddington-landing", Flag: "symbols-file",
		Env: "REDDINGTON_LANDING_SYMBOLS_FILE", Default: ".reddington/symbols.toml",
		Help: "the project's symbol map on the base branch, which the batch's accepted-symbols.toml is compared with; a project without the file holds no symbol"})
	// LandingStatusFile is STATUS.md.
	LandingStatusFile = define(Spec{Key: "landing.status_file", Command: "reddington-landing", Flag: "status-file",
		Env: "REDDINGTON_LANDING_STATUS_FILE", Default: "STATUS.md", Help: "the status file the progress tool checks"})
	// LandingWriteCommand lists the tools that regenerate the project's generated files.
	LandingWriteCommand = define(Spec{Key: "landing.write_command", Command: "reddington-landing", Flag: "write-command",
		Env: "REDDINGTON_LANDING_WRITE_COMMANDS", Kind: KindList,
		DefaultDoc: "python3 -I tools/function_list.py --write",
		Help:       "a command that regenerates a generated file from the sources, run in the working copy in the order given and split on white space (repeat it; for example the open list)"})
	// LandingStatusCommand is the progress check that prints what STATUS.md must say.
	LandingStatusCommand = define(Spec{Key: "landing.status_command", Command: "reddington-landing", Flag: "status-command",
		Env: "REDDINGTON_LANDING_STATUS_COMMAND", Default: "python3 -I tools/progress.py --status STATUS.md",
		Help: "the project's progress check; the instruction it prints for STATUS.md is applied until it passes"})
	// LandingCheckCommand lists the project's own required check.
	LandingCheckCommand = define(Spec{Key: "landing.check_command", Command: "reddington-landing", Flag: "check-command",
		Env: "REDDINGTON_LANDING_CHECK_COMMANDS", Kind: KindList,
		DefaultDoc: "python3 -I tools/public_check.py --history, python3 -I tools/progress.py --status STATUS.md, python3 -I tools/function_list.py --check",
		Help:       "a command of the project's required check, run locally before anything is pushed; repeat it, one per step of the project's check workflow"})
	// LandingCheckName is the required check on the forge.
	LandingCheckName = define(Spec{Key: "landing.check_name", Command: "reddington-landing", Flag: "check-name",
		Env: "REDDINGTON_LANDING_CHECK_NAME", Default: "check", Help: "the name of the forge's required check, which must be green before the merge"})
	// LandingLimit is the cap of one pull request.
	LandingLimit = define(Spec{Key: "landing.limit", Command: "reddington-landing", Flag: "limit", Env: "REDDINGTON_LANDING_LIMIT",
		Kind: KindInt, Default: "25", Help: "the most functions in one pull request; a source file moves whole"})
	// LandingBranchPrefix starts the branch name.
	LandingBranchPrefix = define(Spec{Key: "landing.branch_prefix", Command: "reddington-landing", Flag: "branch-prefix",
		Env: "REDDINGTON_LANDING_BRANCH_PREFIX", Default: "reddington/landing", Help: "the start of the branch name; the release tag and a hash of the batch follow"})

	// LandingForge names the forge's API dialect.
	LandingForge = define(Spec{Key: "landing.forge", Command: "reddington-landing", Flag: "forge", Env: "REDDINGTON_LANDING_FORGE",
		Default: "github", Help: "the forge's API: github or gitea"})
	// LandingAPIURL is the forge's API base URL.
	LandingAPIURL = define(Spec{Key: "landing.api_url", Command: "reddington-landing", Flag: "api-url", Env: "REDDINGTON_LANDING_API_URL",
		Help: "the forge's API base URL (required with --real); https, or http on loopback only"})
	// LandingTokenEnv names the variable holding the token.
	LandingTokenEnv = define(Spec{Key: "landing.token_env", Command: "reddington-landing", Flag: "token-env", Env: "REDDINGTON_LANDING_TOKEN_ENV",
		Help: "the NAME of the environment variable that holds the bot's forge token (the token itself is never a setting)"})
	// LandingTokenFile names the file holding the token.
	LandingTokenFile = define(Spec{Key: "landing.token_file", Command: "reddington-landing", Flag: "token-file", Env: "REDDINGTON_LANDING_TOKEN_FILE",
		Help: "path of a mode 600 file that holds the bot's forge token (the token itself is never a setting)"})
	// LandingUserAgent is sent with every forge request.
	LandingUserAgent = define(Spec{Key: "landing.user_agent", Command: "reddington-landing", Flag: "user-agent", Env: "REDDINGTON_LANDING_USER_AGENT",
		Default: "reddington-landing", Help: "the User-Agent sent to the forge"})
	// LandingPoll is the wait between looks at the forge's check.
	LandingPoll = define(Spec{Key: "landing.poll", Command: "reddington-landing", Flag: "poll", Env: "REDDINGTON_LANDING_POLL",
		Kind: KindDuration, Default: "30s", Help: "the wait between two looks at the forge's check"})
	// LandingTimeout bounds the wait for a check.
	LandingTimeout = define(Spec{Key: "landing.timeout", Command: "reddington-landing", Flag: "timeout", Env: "REDDINGTON_LANDING_TIMEOUT",
		Kind: KindDuration, Default: "45m", Help: "how long to wait for one commit's check before the pull request is left open"})
	// LandingToolTimeout bounds one project tool.
	LandingToolTimeout = define(Spec{Key: "landing.tool_timeout", Command: "reddington-landing", Flag: "tool-timeout",
		Env: "REDDINGTON_LANDING_TOOL_TIMEOUT", Kind: KindDuration, Default: "10m", Help: "the longest one project tool or git command may run"})

	// LandingCreditLogin is the public login fleet work is credited to.
	LandingCreditLogin = define(Spec{Key: "landing.credit_login", Command: "reddington-landing", Flag: "credit-login",
		Env: "REDDINGTON_LANDING_CREDIT_LOGIN", Help: "the public forge login that fleet work is credited to (required)"})
	// LandingCreditName is the name on the co-author trailer.
	LandingCreditName = define(Spec{Key: "landing.credit_name", Command: "reddington-landing", Flag: "credit-name",
		Env: "REDDINGTON_LANDING_CREDIT_NAME", Help: "the public name on the Co-authored-by trailer (required)"})
	// LandingCreditEmail is the address on the co-author trailer.
	LandingCreditEmail = define(Spec{Key: "landing.credit_email", Command: "reddington-landing", Flag: "credit-email",
		Env: "REDDINGTON_LANDING_CREDIT_EMAIL", Help: "the public no-reply address on the Co-authored-by trailer (required)"})
	// LandingBotName is the bot's commit name.
	LandingBotName = define(Spec{Key: "landing.bot_name", Command: "reddington-landing", Flag: "bot-name", Env: "REDDINGTON_LANDING_BOT_NAME",
		Help: "the author and committer name of the bot's commits (required)"})
	// LandingBotEmail is the bot's commit address.
	LandingBotEmail = define(Spec{Key: "landing.bot_email", Command: "reddington-landing", Flag: "bot-email", Env: "REDDINGTON_LANDING_BOT_EMAIL",
		Help: "the author and committer email of the bot's commits, a no-reply address (required)"})

	// LandingServerURL is the coordinator that keeps the ledger.
	LandingServerURL = define(Spec{Key: "landing.server_url", Command: "reddington-landing", Flag: "server-url", Env: "REDDINGTON_LANDING_SERVER_URL",
		Help: "the coordinator's base URL, where refusals are recorded (required with --real)"})
	// LandingConfigHash names the registration.
	LandingConfigHash = define(Spec{Key: "landing.config_hash", Command: "reddington-landing", Flag: "config-hash", Env: "REDDINGTON_LANDING_CONFIG_HASH",
		Help: "the config hash of the project's registration on the coordinator (required with --real)"})
	// LandingVerifierSeedFile holds the verifier's seed.
	LandingVerifierSeedFile = define(Spec{Key: "landing.verifier_seed_file", Command: "reddington-landing", Flag: "verifier-seed-file",
		Env:  "REDDINGTON_LANDING_VERIFIER_SEED_FILE",
		Help: "a mode 600 file holding the project's trusted verifier's base64 Ed25519 seed, which signs refusals (required with --real)"})

	// LandingTarget is the program, for proving that a tail is padding.
	LandingTarget = define(Spec{Key: "landing.target", Command: "reddington-landing", Flag: "target", Env: "REDDINGTON_LANDING_TARGET",
		Help: "the program the project matches, a 32-bit PE file, read to prove that a tail is linker fill; without it no tail is called padding"})
	// LandingFamily names the compiler family, which decides the fill bytes.
	LandingFamily = define(Spec{Key: "landing.family", Command: "reddington-landing", Flag: "family", Env: "REDDINGTON_LANDING_FAMILY",
		Help: "the compiler family whose fill bytes a tail is compared with: borland or msvc (required with --target)"})
)
