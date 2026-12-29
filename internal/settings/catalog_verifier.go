package settings

// Settings of the verifier (reddington verifier), which gates a decomp project's pull requests. Nothing about one
// deployment is built in. The forge token is never a setting: a setting only names the file that holds it.
var (
	// VerifierRepo is the project's repository on the forge.
	VerifierRepo = define(Spec{Key: "verifier.repo", Command: "reddington-verifier", Flag: "repo", Env: "REDDINGTON_VERIFIER_REPO",
		Help: "the project's repository on the forge as owner/repo (required to poll)"})
	// VerifierRemote is the clone URL.
	VerifierRemote = define(Spec{Key: "verifier.remote", Command: "reddington-verifier", Flag: "remote", Env: "REDDINGTON_VERIFIER_REMOTE",
		Help: "the public clone URL of the project's repository; check also takes a local path (required)"})
	// VerifierBranch is the branch pull requests are made against.
	VerifierBranch = define(Spec{Key: "verifier.branch", Command: "reddington-verifier", Flag: "branch", Env: "REDDINGTON_VERIFIER_BRANCH",
		Default: "main", Help: "the branch a pull request must be against"})
	// VerifierConfig is the project's registered config.
	VerifierConfig = define(Spec{Key: "verifier.config", Command: "reddington-verifier", Flag: "config", Env: "REDDINGTON_VERIFIER_CONFIG",
		Help: "the project's config.toml: its target and compiler pins and the gate switches of its verify_command (required)"})
	// VerifierTarget is the verifier's copy of the program.
	VerifierTarget = define(Spec{Key: "verifier.target", Command: "reddington-verifier", Flag: "target", Env: "REDDINGTON_VERIFIER_TARGET",
		Help: "this host's copy of the target executable (required)"})
	// VerifierCompilerDir is the unpacked compiler.
	VerifierCompilerDir = define(Spec{Key: "verifier.compiler_dir", Command: "reddington-verifier", Flag: "compiler-dir",
		Env: "REDDINGTON_VERIFIER_COMPILER_DIR", Help: "this host's unpacked compiler (required)"})
	// VerifierImage is the image the gate runs in.
	VerifierImage = define(Spec{Key: "verifier.image", Command: "reddington-verifier", Flag: "image", Env: "REDDINGTON_VERIFIER_IMAGE",
		Help: "the container image that holds the gate, and Wine for a Windows compiler (required)"})
	// VerifierEngine is the container program.
	VerifierEngine = define(Spec{Key: "verifier.engine", Command: "reddington-verifier", Flag: "engine", Env: "REDDINGTON_VERIFIER_ENGINE",
		Default: "docker", Help: "the container program: docker or podman"})
	// VerifierGateCommand is the gate inside the image.
	VerifierGateCommand = define(Spec{Key: "verifier.gate_command", Command: "reddington-verifier", Flag: "gate-command",
		Env: "REDDINGTON_VERIFIER_GATE_COMMAND", Default: "reddington-x86gate", Help: "the gate program inside the image"})
	// VerifierWorkDir holds the clone and the job directories.
	VerifierWorkDir = define(Spec{Key: "verifier.work_dir", Command: "reddington-verifier", Flag: "work-dir", Env: "REDDINGTON_VERIFIER_WORK_DIR",
		Help: "a directory of the verifier's own for its clone and its job directories (required)"})
	// VerifierState is the state file.
	VerifierState = define(Spec{Key: "verifier.state", Command: "reddington-verifier", Flag: "state", Env: "REDDINGTON_VERIFIER_STATE",
		Help: "the state file: answered heads, authors, limits and blocks (required to poll)"})
	// VerifierTokenFile names the file that holds the forge token.
	VerifierTokenFile = define(Spec{Key: "verifier.token_file", Command: "reddington-verifier", Flag: "token-file",
		Env: "REDDINGTON_VERIFIER_TOKEN_FILE", Help: "the mode 600 file that holds the forge token (required to poll)"})
	// VerifierAPIURL is the forge's API.
	VerifierAPIURL = define(Spec{Key: "verifier.api_url", Command: "reddington-verifier", Flag: "api-url", Env: "REDDINGTON_VERIFIER_API_URL",
		Default: "https://api.github.com", Help: "the forge's API address"})
	// VerifierReal opts in to posting.
	VerifierReal = define(Spec{Key: "verifier.real", Command: "reddington-verifier", Flag: "real", Kind: KindBool,
		FlagOnly: "an explicit opt-in: the environment must never switch on posting",
		Help:     "post the status, the comment and the label; without it a poll is a dry run that posts nothing and keeps no state"})
	// VerifierInterval repeats a poll.
	VerifierInterval = define(Spec{Key: "verifier.interval", Command: "reddington-verifier", Flag: "interval", Env: "REDDINGTON_VERIFIER_INTERVAL",
		Kind: KindDuration, Default: "0s", Help: "poll again after this long; 0 polls once"})
	// VerifierFunctionsFile is the base branch's matched list.
	VerifierFunctionsFile = define(Spec{Key: "verifier.functions_file", Command: "reddington-verifier", Flag: "functions-file",
		Env: "REDDINGTON_VERIFIER_FUNCTIONS_FILE", Default: ".reddington/functions.toml",
		Help: "the matched function list, read from the base branch"})
	// VerifierOpenFile is the base branch's open list.
	VerifierOpenFile = define(Spec{Key: "verifier.open_file", Command: "reddington-verifier", Flag: "open-file",
		Env: "REDDINGTON_VERIFIER_OPEN_FILE", Default: ".reddington/open.toml",
		Help: "the open function list, read from the base branch; a project may have none"})
	// VerifierSymbolsFile is the base branch's symbol map.
	VerifierSymbolsFile = define(Spec{Key: "verifier.symbols_file", Command: "reddington-verifier", Flag: "symbols-file",
		Env: "REDDINGTON_VERIFIER_SYMBOLS_FILE", Default: ".reddington/symbols.toml",
		Help: "the symbol map, read from the base branch; a project may have none"})
	// VerifierJobs is how many functions are gated at once.
	VerifierJobs = define(Spec{Key: "verifier.jobs", Command: "reddington-verifier", Flag: "jobs", Env: "REDDINGTON_VERIFIER_JOBS",
		Kind: KindInt, Default: "4", Help: "how many functions the gate compiles at once"})
	// VerifierMemory caps the container's memory.
	VerifierMemory = define(Spec{Key: "verifier.memory", Command: "reddington-verifier", Flag: "memory", Env: "REDDINGTON_VERIFIER_MEMORY",
		Default: "4g", Help: "the container's memory limit"})
	// VerifierCPUs caps the container's processors.
	VerifierCPUs = define(Spec{Key: "verifier.cpus", Command: "reddington-verifier", Flag: "cpus", Env: "REDDINGTON_VERIFIER_CPUS",
		Default: "4", Help: "the container's processor limit"})
	// VerifierUser is the user the gate runs as.
	VerifierUser = define(Spec{Key: "verifier.user", Command: "reddington-verifier", Flag: "user", Env: "REDDINGTON_VERIFIER_USER",
		Default: "10001:10001", Help: "the user and group the gate runs as inside the container"})
	// VerifierTimeout bounds one gate run.
	VerifierTimeout = define(Spec{Key: "verifier.timeout", Command: "reddington-verifier", Flag: "timeout", Env: "REDDINGTON_VERIFIER_TIMEOUT",
		Kind: KindDuration, Default: "2h",
		Help: "the longest one gate run may take; a pull request that passes it is refused"})
	// VerifierBase and VerifierHead name the commits of check.
	VerifierBase = define(Spec{Key: "verifier.base_commit", Command: "reddington-verifier", Flag: "base", FlagOnly: "a per-run argument",
		Help: "check: the base commit, 40 hex digits"})
	VerifierHead = define(Spec{Key: "verifier.head_commit", Command: "reddington-verifier", Flag: "head", FlagOnly: "a per-run argument",
		Help: "check: the head commit, 40 hex digits"})
)
