package settings

// Settings that more than one command reads. A shared setting has one name, one variable and one meaning everywhere.
var (
	// ServerURL is the coordinator's base URL.
	ServerURL = define(Spec{Key: "shared.server", Command: "shared", Flag: "server", Env: "REDDINGTON_SERVER", EnvAliases: []string{"REDDINGTON_SERVER_URL"}, FileKey: "server",
		Help: "the Reddington server base URL (where a project config is read, its server URL is the default)"})
	// ProjectID is the id a project is registered under.
	ProjectID = define(Spec{Key: "shared.project_id", Command: "shared", Flag: "project-id", Env: "REDDINGTON_PROJECT_ID",
		Help: "the project id the server registered (default: the project config's id)"})
	// ProjectName is ProjectID under the flag name the connect commands use.
	ProjectName = define(Spec{Key: "shared.project", Command: "shared", Flag: "project", Env: "REDDINGTON_PROJECT_ID",
		SharesEnv: true, Help: "the project id to connect to"})
	// ProjectConfig is the project's .reddington/config.toml.
	ProjectConfig = define(Spec{Key: "shared.project_config", Command: "shared", Flag: "config", Env: "REDDINGTON_PROJECT_CONFIG", EnvAliases: []string{"REDDINGTON_CONFIG"},
		Help: "path of the project's .reddington/config.toml"})
	// Label is the short name an operator sees when approving a connection.
	Label = define(Spec{Key: "shared.label", Command: "shared", Flag: "label", Env: "REDDINGTON_CONTRIBUTOR_LABEL",
		Help: "a short name (printable ASCII) the operator sees when approving, for example this machine"})
	// PollEvery is how often a connect command asks whether the operator approved.
	PollEvery = define(Spec{Key: "shared.poll_every", Command: "shared", Flag: "poll-every", Env: "REDDINGTON_POLL_EVERY",
		Kind: KindDuration, Default: "3s", Help: "how often to ask whether the operator has approved"})
	// ContributorKeyFile keeps the contributor key in a file instead of the OS keyring.
	ContributorKeyFile = define(Spec{Key: "shared.contributor_key_file", Command: "shared", Flag: "contributor-key-file",
		Env: "REDDINGTON_CONTRIBUTOR_KEY_FILE", DefaultDoc: "<user state dir>/reddington/contributor-<server hash>.key",
		Help: "keep the contributor key and id in this owner-only file (mode 0600, or on Windows a protected DACL for your account alone); without --use-keyring a default file is used"})
	// Tree is the local checkout of a project.
	Tree = define(Spec{Key: "shared.tree", Command: "shared", Flag: "tree", Env: "REDDINGTON_TREE",
		Help: "your checkout of the project; a key file may not lie inside it"})
	// Target is the contributor's own copy of the program being matched.
	Target = define(Spec{Key: "shared.target", Command: "shared", Flag: "target", Env: "REDDINGTON_TARGET",
		Help: "path to your own copy of the target, a ROM or an executable (verified by the project's sha256 set, never copied)"})
	// ToolchainDir is the unpacked compiler directory.
	ToolchainDir = define(Spec{Key: "shared.toolchain_dir", Command: "shared", Flag: "toolchain-dir", Env: "REDDINGTON_TOOLCHAIN_DIR",
		Help: "the pinned, unpacked compiler (toolchain) directory"})
	// CompilerDir is ToolchainDir under the flag name the gate and the bridge use.
	CompilerDir = define(Spec{Key: "shared.compiler_dir", Command: "shared", Flag: "compiler-dir", Env: "REDDINGTON_TOOLCHAIN_DIR",
		SharesEnv: true, Help: "root of the unpacked compiler"})
	// FunctionsFile is the pinned function list.
	FunctionsFile = define(Spec{Key: "shared.functions_file", Command: "shared", Flag: "functions", Env: "REDDINGTON_FUNCTIONS_FILE",
		Help: "the pinned function list, outside the checkout"})
	// SymbolsFile is the pinned symbol map.
	SymbolsFile = define(Spec{Key: "shared.symbols_file", Command: "shared", Flag: "symbols", Env: "REDDINGTON_SYMBOLS_FILE",
		Help: "the pinned symbol map, outside the tree (when the config names work.symbols)"})
	// HTTPTimeout bounds one request a command makes to a server or a forge.
	HTTPTimeout = define(Spec{Key: "shared.http_timeout", Command: "shared", Flag: "http-timeout", Env: "REDDINGTON_HTTP_TIMEOUT",
		Kind: KindDuration, Default: "30s", Help: "the time one HTTP request to the server or the PR host may take"})
)

// AllowHTTP accepts an http server URL on a private network. It is shared by every command that reads or serves a project
// config or contacts a server.
var AllowHTTP = define(Spec{Key: "shared.allow_http", Command: "shared", Flag: "allow-http", Env: "REDDINGTON_ALLOW_HTTP", Kind: KindBool,
	Help: "accept a plain http server.url when its host is a loopback, private or link-local IP address, localhost or a name of one label " +
		"(traffic is then unencrypted; results stay signed). Public hosts and names with dots need https"})

// UseKeyring opts in to the OS keyring for the contributor and submission keys.
var UseKeyring = define(Spec{Key: "shared.use_keyring", Command: "shared", Flag: "use-keyring", Env: "REDDINGTON_USE_KEYRING", Kind: KindBool,
	Help: "keep and read the contributor and submission keys in the OS keyring (off by default: a key file or a variable is used)"})

// SubmissionKeyFile names a mode 600 file that holds the submission key.
var SubmissionKeyFile = define(Spec{Key: "shared.submission_key_file", Command: "shared", Flag: "submission-key-file",
	Env: "REDDINGTON_SUBMISSION_KEY_FILE", Help: "path of a mode 600 file that holds the base64 Ed25519 submission seed (the seed itself is never a setting)"})
