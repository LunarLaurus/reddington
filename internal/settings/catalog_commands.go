package settings

// DefaultDecompRepo is the repository the thin client resolves when no repository is given anywhere.
const DefaultDecompRepo = "https://github.com/jaytheham/body-harvest-decompilation"

// Settings of the thin client, reddington.
var (
	// ClientRepo is the decomp repository the client resolves.
	ClientRepo = define(Spec{Key: "client.repo", Command: "reddington", Flag: "repo", Env: "REDDINGTON_REPO", FileKey: "repo",
		Default: DefaultDecompRepo, Help: "decomp repository URL"})
	// ClientConfig is the client's local settings file.
	ClientConfig = define(Spec{Key: "client.config", Command: "reddington", Flag: "config", Env: "REDDINGTON_LOCAL_CONFIG",
		DefaultDoc: "<user state dir>/reddington/local.json", Help: "path to a local settings file"})
	// ClientTidy previews an asset tidy-up.
	ClientTidy = define(Spec{Key: "client.tidy", Command: "reddington", Flag: "tidy", Kind: KindBool,
		FlagOnly: "a per-run action", Help: "preview or apply asset tidy-up"})
	// ClientConfirmTidy applies a previewed tidy-up.
	ClientConfirmTidy = define(Spec{Key: "client.confirm_tidy", Command: "reddington", Flag: "confirm-tidy", Kind: KindBool,
		FlagOnly: "a deletion must be confirmed on the command line", Help: "apply the tidy-up previewed by --tidy"})
	// ClientStatusPort is the loopback port of the status page.
	ClientStatusPort = define(Spec{Key: "client.status_port", Command: "reddington", Flag: "status-port", Env: "REDDINGTON_STATUS_PORT",
		Kind: KindInt, Default: "7070", Help: "local status page port (loopback only)"})
	// ClientOnce sets up assets and exits.
	ClientOnce = define(Spec{Key: "client.once", Command: "reddington", Flag: "once", Kind: KindBool,
		FlagOnly: "a per-run mode", Help: "set up assets and exit without the status page"})
	// ClientTrustFingerprint approves a server fingerprint.
	ClientTrustFingerprint = define(Spec{Key: "client.trust_server_fingerprint", Command: "reddington", Flag: "trust-server-fingerprint",
		FlagOnly: "a trust decision must be made on the command line", Help: "explicitly approve a server fingerprint"})
	// ClientROM is the older name of --target.
	ClientROM = define(Spec{Key: "client.rom", Command: "reddington", Flag: "rom",
		FlagOnly: "kept for existing setups; use REDDINGTON_TARGET", Help: "the same as --target, kept for existing setups"})
	// ClientStatusHeaderTimeout bounds how long a status page client may take to send its request.
	ClientStatusHeaderTimeout = define(Spec{Key: "client.status_read_header_timeout", Command: "reddington",
		Flag: "status-read-header-timeout", Env: "REDDINGTON_STATUS_READ_HEADER_TIMEOUT", Kind: KindDuration, Default: "10s",
		Help: "how long a status page client may take to send its request headers"})
)

// Settings of the coordinator, reddington-server. Each of the four with a FileKey is also a key of the server's JSON config
// file; the order is flag, environment, config file, default.
var (
	// ServerConfig is the server's JSON config file.
	ServerConfig = define(Spec{Key: "server.config", Command: "reddington-server", Flag: "config", Env: "REDDINGTON_SERVER_CONFIG",
		DefaultDoc: "<user config dir>/reddington/server.json", Help: "path to the server JSON config file"})
	// ServerListen is the address the server binds.
	ServerListen = define(Spec{Key: "server.listen_address", Command: "reddington-server", Flag: "listen", Env: "REDDINGTON_LISTEN_ADDRESS",
		FileKey: "listen_address", Default: "127.0.0.1:7071", Help: "address the server listens on (host:port)"})
	// ServerSigningKey is the path of the server's signing key.
	ServerSigningKey = define(Spec{Key: "server.signing_key_path", Command: "reddington-server", Flag: "signing-key",
		Env: "REDDINGTON_SIGNING_KEY_PATH", FileKey: "signing_key_path", DefaultDoc: "<state dir>/signing.key",
		Help: "path of the server's signing key file"})
	// ServerStateDir is where the ledger and keys are kept.
	ServerStateDir = define(Spec{Key: "server.state_dir", Command: "reddington-server", Flag: "state-dir", Env: "REDDINGTON_STATE_DIR",
		FileKey: "state_dir", DefaultDoc: "<user state dir>/reddington", Help: "directory the ledger and state are kept in"})
	// ServerLeaseTTL is how long a lease lasts, in seconds.
	ServerLeaseTTL = define(Spec{Key: "server.lease_ttl_seconds", Command: "reddington-server", Flag: "lease-ttl",
		Env: "REDDINGTON_LEASE_TTL_SECONDS", FileKey: "lease_ttl_seconds", Kind: KindInt, Default: "300",
		Help: "seconds a lease on a shard or function lasts"})
	// ServerReadHeaderTimeout bounds how long a client may take to send request headers.
	ServerReadHeaderTimeout = define(Spec{Key: "server.read_header_timeout", Command: "reddington-server", Flag: "read-header-timeout",
		Env: "REDDINGTON_SERVER_READ_HEADER_TIMEOUT", Kind: KindDuration, Default: "5s",
		Help: "how long a client may take to send its request headers (the public and the admin listener)"})
	// ServerShutdownTimeout bounds the graceful shutdown.
	ServerShutdownTimeout = define(Spec{Key: "server.shutdown_timeout", Command: "reddington-server", Flag: "shutdown-timeout",
		Env: "REDDINGTON_SERVER_SHUTDOWN_TIMEOUT", Kind: KindDuration, Default: "10s", Help: "how long a shutdown waits for requests to finish"})
	// ServerAdminTimeout bounds one request of an admin subcommand.
	ServerAdminTimeout = define(Spec{Key: "server.admin_timeout", Command: "reddington-server", Flag: "admin-timeout",
		Env: "REDDINGTON_SERVER_ADMIN_TIMEOUT", Kind: KindDuration, Default: "10s",
		Help: "how long one request of an admin subcommand (approve, deny, revoke, connections, contributors) may take"})
	// ServerReservedPorts are port ranges the server refuses to bind.
	ServerReservedPorts = define(Spec{Key: "server.reserved_ports", Command: "reddington-server", Flag: "reserved-ports",
		Env: "REDDINGTON_RESERVED_PORTS", FileKey: "reserved_ports", Default: "8000-8999",
		Help: "port ranges the server refuses to listen on, comma separated, each N or N-M (none: allow every port)"})
)

// Limits of the coordinator that are also keys of its JSON config file.
var (
	// ServerConnectTTL is how long a connection code waits for the operator, in seconds.
	ServerConnectTTL = define(Spec{Key: "server.connect_ttl_seconds", Command: "reddington-server", Flag: "connect-ttl",
		Env: "REDDINGTON_CONNECT_TTL_SECONDS", FileKey: "connect_ttl_seconds", Kind: KindInt, Default: "600",
		Help: "seconds a connection code waits for the operator to approve"})
	// ServerMaxPendingPerIP is how many unapproved requests one source may hold.
	ServerMaxPendingPerIP = define(Spec{Key: "server.max_pending_per_ip", Command: "reddington-server", Flag: "max-pending-per-ip",
		Env: "REDDINGTON_MAX_PENDING_PER_IP", FileKey: "max_pending_per_ip", Kind: KindInt, Default: "5",
		Help: "unapproved connection requests one source address may hold"})
	// ServerMaxPendingTotal bounds the table of unapproved requests.
	ServerMaxPendingTotal = define(Spec{Key: "server.max_pending_total", Command: "reddington-server", Flag: "max-pending-total",
		Env: "REDDINGTON_MAX_PENDING_TOTAL", FileKey: "max_pending_total", Kind: KindInt, Default: "1000",
		Help: "unapproved connection requests the server holds in all"})
	// ServerSignatureWindow is how far a signed request's time may differ from the clock, in seconds.
	ServerSignatureWindow = define(Spec{Key: "server.signature_window_seconds", Command: "reddington-server", Flag: "signature-window",
		Env: "REDDINGTON_SIGNATURE_WINDOW_SECONDS", FileKey: "signature_window_seconds", Kind: KindInt, Default: "300",
		Help: "seconds a signed request's timestamp may differ from the server clock"})
)

// ServerAllowHTTP lets the server load project configs whose server.url is an http URL on a private network.
var ServerAllowHTTP = define(Spec{Key: "server.allow_http", Command: "reddington-server", Flag: "allow-http", Env: "REDDINGTON_ALLOW_HTTP",
	SharesEnv: true, FileKey: "allow_http", Kind: KindBool,
	Help: "serve projects whose config names a plain http server.url on a private network, and let the coordinator clone a project from a plain http repo URL (traffic is then unencrypted)"})
