package settings

// Settings of the contributor worker, reddington-worker, beyond the shared ones.
var (
	// WorkerGenerator picks the generator to claim.
	WorkerGenerator = define(Spec{Key: "worker.generator", Command: "reddington-worker", Flag: "generator", Env: "REDDINGTON_GENERATOR",
		Help: "generator to claim (default: permute for a ROM project; for a func-bytes project the first generator its config declares, flags when it declares none); a func-bytes project may use only flags, author, seeds or permute"})
	// WorkerKeygenSeedFile is where keygen writes a new seed.
	WorkerKeygenSeedFile = define(Spec{Key: "worker.keygen_seed_file", Command: "reddington-worker keygen", Flag: "seed-file",
		FlagOnly: "a per-run argument: each key gets its own file",
		Help:     "keygen: the new owner-only file (mode 600, or on Windows a protected DACL for your account alone) the Ed25519 seed is written to; an existing file is never replaced"})
	// WorkerFunction names the function to work on.
	WorkerFunction = define(Spec{Key: "worker.function", Command: "reddington-worker", Flag: "function", FlagOnly: "a per-run argument",
		Help: "function to work on (func-bytes projects)"})
	// WorkerContributor is the public contributor id.
	WorkerContributor = define(Spec{Key: "worker.contributor", Command: "reddington-worker", Flag: "contributor", Env: "REDDINGTON_CONTRIBUTOR_ID",
		Help: "public contributor id recorded in the ledger"})
	// WorkerOpen marks the functions file as the open list.
	WorkerOpen = define(Spec{Key: "worker.open", Command: "reddington-worker", Flag: "open", Kind: KindBool,
		FlagOnly: "it changes how the --functions file is read, so it goes with the file on the command line",
		Help:     "the --functions file is the pinned list of open functions (config work.open)"})
	// WorkerSubmissionKey is the runtime Ed25519 seed.
	WorkerSubmissionKey = define(Spec{Key: "worker.submission_key", Command: "reddington-worker", Flag: "submission-key",
		Env: "REDDINGTON_SUBMISSION_KEY", Secret: true, Help: "runtime base64 Ed25519 seed (tests and local use; prefer --submission-key-file)"})
	// WorkerVerifierSeed is the trusted verifier's Ed25519 seed.
	WorkerVerifierSeed = define(Spec{Key: "worker.verifier_seed", Command: "reddington-worker", Env: "REDDINGTON_VERIFIER_SEED",
		Secret: true, Help: "the trusted verifier's base64 Ed25519 seed; with it --process tells the server which functions were confirmed"})
	// WorkerVerifierSeedFile is a mode 600 file holding the verifier's seed, such as one keygen wrote.
	WorkerVerifierSeedFile = define(Spec{Key: "worker.verifier_seed_file", Command: "reddington-worker",
		Env:  "REDDINGTON_VERIFIER_SEED_FILE",
		Help: "a mode 600 file holding the trusted verifier's base64 Ed25519 seed (instead of REDDINGTON_VERIFIER_SEED)"})
	// WorkerProcess runs the trusted gate and publishes a PR.
	WorkerProcess = define(Spec{Key: "worker.process", Command: "reddington-worker", Flag: "process", Kind: KindBool,
		FlagOnly: "an explicit opt-in", Help: "after submitting, run the trusted gate and publish an attributed PR"})
	// WorkerContributorName is the name credited on the PR.
	WorkerContributorName = define(Spec{Key: "worker.contributor_name", Command: "reddington-worker", Flag: "contributor-name",
		Env: "REDDINGTON_CONTRIBUTOR_NAME", Help: "public contributor name for PR attribution"})
	// WorkerContributorEmail is the email credited on the PR.
	WorkerContributorEmail = define(Spec{Key: "worker.contributor_email", Command: "reddington-worker", Flag: "contributor-email",
		Env: "REDDINGTON_CONTRIBUTOR_EMAIL", Help: "public contributor email for PR attribution"})
	// WorkerContributorLogin is the optional public login.
	WorkerContributorLogin = define(Spec{Key: "worker.contributor_login", Command: "reddington-worker", Flag: "contributor-login",
		Env: "REDDINGTON_CONTRIBUTOR_LOGIN", Help: "optional public contributor login"})
	// PRRepo is the repository a PR is opened on.
	PRRepo = define(Spec{Key: "pr.repo", Command: "reddington-worker", Flag: "repo", Env: "REDDINGTON_PR_REPO",
		Help: "PR repository as owner/repo"})
	// PRBase is the base branch of a PR.
	PRBase = define(Spec{Key: "pr.base", Command: "reddington-worker", Flag: "base", Env: "REDDINGTON_PR_BASE", Help: "PR base branch"})
	// PRHead is the head branch of a PR.
	PRHead = define(Spec{Key: "pr.head", Command: "reddington-worker", Flag: "head", FlagOnly: "a per-run argument",
		Help: "PR head branch"})
	// PRTitle is the title of a PR.
	PRTitle = define(Spec{Key: "pr.title", Command: "reddington-worker", Flag: "title", Env: "REDDINGTON_PR_TITLE",
		Default: "Reddington: verified match", Help: "PR title"})
	// PRRealPR opts in to opening a real PR.
	PRRealPR = define(Spec{Key: "pr.real", Command: "reddington-worker", Flag: "real-pr", Kind: KindBool,
		FlagOnly: "an explicit opt-in: the environment must never switch on a real PR",
		Help:     "explicit opt-in: open a real PR instead of the dry run"})
	// PRAPIURL is the PR host's API base URL.
	PRAPIURL = define(Spec{Key: "pr.api_url", Command: "reddington-worker", Flag: "pr-api-url", Env: "REDDINGTON_PR_API_URL",
		Help: "PR host API base URL (required with --real-pr); https, or http on loopback only"})
	// PRTokenEnv names the environment variable that holds the PR token.
	PRTokenEnv = define(Spec{Key: "pr.token_env", Command: "reddington-worker", Flag: "pr-token-env", Env: "REDDINGTON_PR_TOKEN_ENV",
		Help: "the NAME of the environment variable that holds the PR token (the token itself is never a setting)"})
	// PRTokenFile names the mode 600 file that holds the PR token.
	PRTokenFile = define(Spec{Key: "pr.token_file", Command: "reddington-worker", Flag: "pr-token-file", Env: "REDDINGTON_PR_TOKEN_FILE",
		Help: "path of a mode 600 file that holds the PR token (the token itself is never a setting)"})
	// PRUseKeyring opts in to the OS keyring as the PR token store.
	PRUseKeyring = define(Spec{Key: "pr.use_keyring", Command: "reddington-worker", Flag: "pr-use-keyring", Env: "REDDINGTON_PR_USE_KEYRING",
		Kind: KindBool, Help: "read the PR token from the OS keyring (off by default; a token file or variable is used first)"})
	// PRKeyringService is the OS keyring service of the PR token.
	PRKeyringService = define(Spec{Key: "pr.keyring_service", Command: "reddington-worker", Flag: "pr-keyring-service",
		Env: "REDDINGTON_PR_KEYRING_SERVICE", Default: "reddington", Help: "OS keyring service for the PR token (with --pr-use-keyring)"})
	// PRKeyringUser is the OS keyring user of the PR token.
	PRKeyringUser = define(Spec{Key: "pr.keyring_user", Command: "reddington-worker", Flag: "pr-keyring-user",
		Env: "REDDINGTON_PR_KEYRING_USER", Default: "pr-token", Help: "OS keyring user for the PR token (with --pr-use-keyring)"})
	// PRUserAgent is the User-Agent a PR request carries.
	PRUserAgent = define(Spec{Key: "pr.user_agent", Command: "reddington-worker", Flag: "pr-user-agent", Env: "REDDINGTON_PR_USER_AGENT",
		Default: "reddington-prbot", Help: "the User-Agent the PR host sees; name your own bot here"})
)

// Settings of the MCP bridge, reddington-mcp, beyond the shared ones.
var (
	// MCPKey is the pinned server public key.
	MCPKey = define(Spec{Key: "mcp.key", Command: "reddington-mcp", Flag: "key", Env: "REDDINGTON_SERVER_PUBLIC_KEY",
		Help: "base64 pinned server public key"})
	// MCPIdentity is the contributor identity.
	MCPIdentity = define(Spec{Key: "mcp.identity", Command: "reddington-mcp", Flag: "identity", Env: "REDDINGTON_IDENTITY",
		Help: "contributor identity (never a token)"})
	// MCPPriors is the JSONL prior store.
	MCPPriors = define(Spec{Key: "mcp.priors", Command: "reddington-mcp", Flag: "priors", Env: "REDDINGTON_MCP_PRIORS",
		Help: "optional JSONL prior store"})
	// MCPOutbox is the JSONL candidate outbox.
	MCPOutbox = define(Spec{Key: "mcp.outbox", Command: "reddington-mcp", Flag: "outbox", Env: "REDDINGTON_MCP_OUTBOX",
		Help: "optional JSONL candidate outbox"})
	// MCPRateLimit is how many candidate actions a window allows.
	MCPRateLimit = define(Spec{Key: "mcp.rate_limit", Command: "reddington-mcp", Flag: "rate-limit", Env: "REDDINGTON_MCP_RATE_LIMIT",
		Kind: KindInt, Default: "30", Help: "candidate actions per window"})
	// MCPRateWindow is the rate window in seconds.
	MCPRateWindow = define(Spec{Key: "mcp.rate_window", Command: "reddington-mcp", Flag: "rate-window", Env: "REDDINGTON_MCP_RATE_WINDOW_SECONDS",
		Kind: KindInt, Default: "3600", Help: "rate window in seconds"})
	// MCPSubmit lets the submit tool score and sign.
	MCPSubmit = define(Spec{Key: "mcp.submit", Command: "reddington-mcp", Flag: "submit", Kind: KindBool,
		FlagOnly: "an explicit opt-in: the environment must never let the bridge sign results",
		Help:     "let the submit tool score your source and sign the result row with your contributor key (environment or OS keychain)"})
)

// Settings of the asset installer, reddington-assets.
var (
	// AssetsManifest is the JSON asset manifest.
	AssetsManifest = define(Spec{Key: "assets.manifest", Command: "reddington-assets", Flag: "manifest", Env: "REDDINGTON_ASSETS_MANIFEST",
		Help: "path of the JSON asset manifest"})
	// AssetsDest is the directory assets are stored in.
	AssetsDest = define(Spec{Key: "assets.dest", Command: "reddington-assets", Flag: "dest", Env: "REDDINGTON_ASSETS_DEST",
		Help: "directory the assets are stored in"})
	// AssetsOnly installs one asset.
	AssetsOnly = define(Spec{Key: "assets.only", Command: "reddington-assets", Flag: "only", FlagOnly: "a per-run argument",
		Help: "install only the asset with this name"})
	// AssetsRetries is how many times a failed download is retried.
	AssetsRetries = define(Spec{Key: "assets.retries", Command: "reddington-assets", Flag: "retries", Env: "REDDINGTON_ASSETS_RETRIES",
		Kind: KindInt, Default: "2", Help: "how many times a failed download is tried again"})
	// AssetsMaxUnpacked bounds the bytes an unpack may write.
	AssetsMaxUnpacked = define(Spec{Key: "assets.max_unpacked_bytes", Command: "reddington-assets", Flag: "max-unpacked-bytes",
		Env: "REDDINGTON_ASSETS_MAX_UNPACKED_BYTES", Kind: KindInt, Default: "0",
		Help: "the most bytes one archive may unpack to (0: the built-in limit)"})
)
