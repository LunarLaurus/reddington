# Settings reference

This file is generated from the setting declarations in internal/settings. Do not edit it: change the declaration and run
go run ./scripts/settingsdoc > docs/settings.md. A test fails when the two differ.

## How a value is chosen

A setting is read from the first place that has it:

1. the command-line flag,
2. the environment variable (an empty variable counts as unset),
3. a file layer, where the setting has a file key (the server's JSON config file, the client's local settings file),
4. the default.

Every environment variable starts with REDDINGTON_ and is upper case with underscores. Where a setting once had another
variable name, the older name still works and is listed as an alias; the REDDINGTON_ name wins when both are set.

A bad value stops the command with an error that names the setting and where the value came from. A secret setting is never
printed: not in --help, not in a log, not in an error.

A setting marked flag only has no variable or file key on purpose: it is a per-run argument, an explicit opt-in or a check
that must not be loosened from outside the command line. Setting its variable has no effect.

## Credentials are not settings

A token or key is never the value of a setting. A setting names where a credential lives, and the code that needs it reads it
there:

- The PR token comes from the file named by --pr-token-file (mode 600), else the environment variable named by
  --pr-token-env, else, only with --pr-use-keyring, from the OS keyring. The token never appears in a setting dump, --help,
  a log, an error, a PR body or a result.
- The submission key comes from --submission-key, REDDINGTON_SUBMISSION_KEY or a mode 600 --submission-key-file, the
  contributor key from --contributor-key-file (or the default key file), and the verifier seed from
  REDDINGTON_VERIFIER_SEED. The OS keyring is read only with --use-keyring. reddington-worker keygen --seed-file FILE
  makes a new seed file and prints its public key.
  Those variables hold the key itself, as they always did, and are marked secret below.

## Variable families

Two families of variables are not single settings:

| Variable | Meaning |
|---|---|
| REDDINGTON_COMPILER_<PROFILE> | the program that runs one compiler profile, the profile name in upper case with every other character an underscore (msc-7.0 is REDDINGTON_COMPILER_MSC_7_0) |
| REDDINGTON_ASSET_<NAME> | the token an asset manifest names with token_env; a manifest may name only this family, so no setting uses it |

## Container entrypoint variables

The worker image's entrypoint scripts read a few variables of their own and turn them into flags. They are not settings of a
command, and the commands ignore them: REDDINGTON_PROJECT_REPO, REDDINGTON_PROJECT_REF, REDDINGTON_LOOP_SLEEP,
REDDINGTON_FUNCTION_BATCH, REDDINGTON_NICE, REDDINGTON_ASSET_MANIFEST, REDDINGTON_COMPILER_ASSET, REDDINGTON_COMPILER_SUBDIR
and REDDINGTON_SUBMISSION_KEY_FILE (a Docker secret the entrypoint reads into REDDINGTON_SUBMISSION_KEY). The server image sets
REDDINGTON_CONFIG for its entrypoint, which passes it as --config; the server itself reads REDDINGTON_SERVER_CONFIG. Where a
setting has the same name as one of these (REDDINGTON_PROJECT_ID, REDDINGTON_CONTRIBUTOR_ID, REDDINGTON_GENERATOR,
REDDINGTON_CONTRIBUTOR_KEY_FILE, REDDINGTON_SUBMISSION_KEY), it keeps the meaning the entrypoint gives it.

## Plain http

Reddington requires https for a server URL. --allow-http (REDDINGTON_ALLOW_HTTP) accepts an http server.url when its host is a
loopback, private (RFC 1918, RFC 4193) or link-local IP address, localhost or a name of one label (a compose service name).
Traffic to such a server is not encrypted. Manifests, leases and results stay Ed25519-signed, so what they say cannot be
changed on the way, but anyone on the network can read them. project.repo always requires https.

## deploy

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| deploy.hostname | --hostname | REDDINGTON_TUNNEL_HOSTNAME | empty | string | the public hostname the tunnel serves, for example coordinator.example.org (required) |
| deploy.service | --service | REDDINGTON_TUNNEL_SERVICE | reddington-server:7071 | string | upstream service as host:port |
| deploy.write_config | --write-config | flag only: a per-run argument | empty | string | path to write the tunnel config |

## export

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| export.author_email | --author-email | REDDINGTON_EXPORT_AUTHOR_EMAIL | empty | string | author and committer email of the release commit, a no-reply address (required to publish) |
| export.author_name | --author-name | REDDINGTON_EXPORT_AUTHOR_NAME | empty | string | author and committer name of the release commit (required to publish) |
| export.from | --from | flag only: a per-run argument | empty | string | the export directory to publish |
| export.guard | --guard | REDDINGTON_EXPORT_GUARD (alias PRIVATE_GUARD) | <home>/.claude/hooks/private-guard.py | string | the private-text guard script run on the release commit before the push |
| export.out | --out | flag only: a per-run argument | empty | string | an empty directory for the export |
| export.private | --private | REDDINGTON_EXPORT_PRIVATE_PATTERNS (alias EXPORT_PRIVATE_PATTERNS) | <home>/.claude/private-patterns.txt | string | the private patterns file, or none |
| export.ref | --ref | flag only: a per-run argument | empty | string | the tag or commit to export |
| export.repo | --repo | REDDINGTON_EXPORT_REPO | . | string | the git repository to export from |
| export.rules | --rules | REDDINGTON_EXPORT_RULES | release/github | string | the rules directory |
| export.tag | --tag | flag only: a per-run argument | empty | string | the release tag vMAJOR.MINOR.PATCH |
| export.target | --target | REDDINGTON_EXPORT_TARGET | empty | string | the git URL or path of the shared repository |

## reddington

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| client.config | --config | REDDINGTON_LOCAL_CONFIG | <user state dir>/reddington/local.json | string | path to a local settings file |
| client.confirm_tidy | --confirm-tidy | flag only: a deletion must be confirmed on the command line | empty | boolean | apply the tidy-up previewed by --tidy |
| client.once | --once | flag only: a per-run mode | empty | boolean | set up assets and exit without the status page |
| client.repo | --repo | REDDINGTON_REPO; file key repo | https://github.com/jaytheham/body-harvest-decompilation | string | decomp repository URL |
| client.rom | --rom | flag only: kept for existing setups; use REDDINGTON_TARGET | empty | string | the same as --target, kept for existing setups |
| client.status_port | --status-port | REDDINGTON_STATUS_PORT | 7070 | integer | local status page port (loopback only) |
| client.status_read_header_timeout | --status-read-header-timeout | REDDINGTON_STATUS_READ_HEADER_TIMEOUT | 10s | duration | how long a status page client may take to send its request headers |
| client.tidy | --tidy | flag only: a per-run action | empty | boolean | preview or apply asset tidy-up |
| client.trust_server_fingerprint | --trust-server-fingerprint | flag only: a trust decision must be made on the command line | empty | string | explicitly approve a server fingerprint |

## reddington-assets

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| assets.dest | --dest | REDDINGTON_ASSETS_DEST | empty | string | directory the assets are stored in |
| assets.manifest | --manifest | REDDINGTON_ASSETS_MANIFEST | empty | string | path of the JSON asset manifest |
| assets.max_unpacked_bytes | --max-unpacked-bytes | REDDINGTON_ASSETS_MAX_UNPACKED_BYTES | 0 | integer | the most bytes one archive may unpack to (0: the built-in limit) |
| assets.only | --only | flag only: a per-run argument | empty | string | install only the asset with this name |
| assets.retries | --retries | REDDINGTON_ASSETS_RETRIES | 2 | integer | how many times a failed download is tried again |

## reddington-mcp

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| mcp.identity | --identity | REDDINGTON_IDENTITY | empty | string | contributor identity (never a token) |
| mcp.key | --key | REDDINGTON_SERVER_PUBLIC_KEY | empty | string | base64 pinned server public key |
| mcp.outbox | --outbox | REDDINGTON_MCP_OUTBOX | empty | string | optional JSONL candidate outbox |
| mcp.priors | --priors | REDDINGTON_MCP_PRIORS | empty | string | optional JSONL prior store |
| mcp.rate_limit | --rate-limit | REDDINGTON_MCP_RATE_LIMIT | 30 | integer | candidate actions per window |
| mcp.rate_window | --rate-window | REDDINGTON_MCP_RATE_WINDOW_SECONDS | 3600 | integer | rate window in seconds |
| mcp.submit | --submit | flag only: an explicit opt-in: the environment must never let the bridge sign results | empty | boolean | let the submit tool score your source and sign the result row with your contributor key (environment or OS keychain) |

## reddington-server

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| server.admin_timeout | --admin-timeout | REDDINGTON_SERVER_ADMIN_TIMEOUT | 10s | duration | how long one request of an admin subcommand (approve, deny, revoke, connections, contributors) may take |
| server.allow_http | --allow-http | REDDINGTON_ALLOW_HTTP; file key allow_http | empty | boolean | serve projects whose config names a plain http server.url on a private network (traffic is then unencrypted) |
| server.config | --config | REDDINGTON_SERVER_CONFIG | <user config dir>/reddington/server.json | string | path to the server JSON config file |
| server.connect_ttl_seconds | --connect-ttl | REDDINGTON_CONNECT_TTL_SECONDS; file key connect_ttl_seconds | 600 | integer | seconds a connection code waits for the operator to approve |
| server.lease_ttl_seconds | --lease-ttl | REDDINGTON_LEASE_TTL_SECONDS; file key lease_ttl_seconds | 300 | integer | seconds a lease on a shard or function lasts |
| server.listen_address | --listen | REDDINGTON_LISTEN_ADDRESS; file key listen_address | 127.0.0.1:7071 | string | address the server listens on (host:port) |
| server.max_pending_per_ip | --max-pending-per-ip | REDDINGTON_MAX_PENDING_PER_IP; file key max_pending_per_ip | 5 | integer | unapproved connection requests one source address may hold |
| server.max_pending_total | --max-pending-total | REDDINGTON_MAX_PENDING_TOTAL; file key max_pending_total | 1000 | integer | unapproved connection requests the server holds in all |
| server.read_header_timeout | --read-header-timeout | REDDINGTON_SERVER_READ_HEADER_TIMEOUT | 5s | duration | how long a client may take to send its request headers (the public and the admin listener) |
| server.reserved_ports | --reserved-ports | REDDINGTON_RESERVED_PORTS; file key reserved_ports | 8000-8999 | string | port ranges the server refuses to listen on, comma separated, each N or N-M (none: allow every port) |
| server.shutdown_timeout | --shutdown-timeout | REDDINGTON_SERVER_SHUTDOWN_TIMEOUT | 10s | duration | how long a shutdown waits for requests to finish |
| server.signature_window_seconds | --signature-window | REDDINGTON_SIGNATURE_WINDOW_SECONDS; file key signature_window_seconds | 300 | integer | seconds a signed request's timestamp may differ from the server clock |
| server.signing_key_path | --signing-key | REDDINGTON_SIGNING_KEY_PATH; file key signing_key_path | <state dir>/signing.key | string | path of the server's signing key file |
| server.state_dir | --state-dir | REDDINGTON_STATE_DIR; file key state_dir | <user state dir>/reddington | string | directory the ledger and state are kept in |

## reddington-worker

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| pr.api_url | --pr-api-url | REDDINGTON_PR_API_URL | empty | string | PR host API base URL (required with --real-pr); https, or http on loopback only |
| pr.base | --base | REDDINGTON_PR_BASE | empty | string | PR base branch |
| pr.head | --head | flag only: a per-run argument | empty | string | PR head branch |
| pr.keyring_service | --pr-keyring-service | REDDINGTON_PR_KEYRING_SERVICE | reddington | string | OS keyring service for the PR token (with --pr-use-keyring) |
| pr.keyring_user | --pr-keyring-user | REDDINGTON_PR_KEYRING_USER | pr-token | string | OS keyring user for the PR token (with --pr-use-keyring) |
| pr.real | --real-pr | flag only: an explicit opt-in: the environment must never switch on a real PR | empty | boolean | explicit opt-in: open a real PR instead of the dry run |
| pr.repo | --repo | REDDINGTON_PR_REPO | empty | string | PR repository as owner/repo |
| pr.title | --title | REDDINGTON_PR_TITLE | Reddington: verified match | string | PR title |
| pr.token_env | --pr-token-env | REDDINGTON_PR_TOKEN_ENV | empty | string | the NAME of the environment variable that holds the PR token (the token itself is never a setting) |
| pr.token_file | --pr-token-file | REDDINGTON_PR_TOKEN_FILE | empty | string | path of a mode 600 file that holds the PR token (the token itself is never a setting) |
| pr.use_keyring | --pr-use-keyring | REDDINGTON_PR_USE_KEYRING | empty | boolean | read the PR token from the OS keyring (off by default; a token file or variable is used first) |
| pr.user_agent | --pr-user-agent | REDDINGTON_PR_USER_AGENT | reddington-prbot | string | the User-Agent the PR host sees; name your own bot here |
| worker.contributor | --contributor | REDDINGTON_CONTRIBUTOR_ID | empty | string | public contributor id recorded in the ledger |
| worker.contributor_email | --contributor-email | REDDINGTON_CONTRIBUTOR_EMAIL | empty | string | public contributor email for PR attribution |
| worker.contributor_login | --contributor-login | REDDINGTON_CONTRIBUTOR_LOGIN | empty | string | optional public contributor login |
| worker.contributor_name | --contributor-name | REDDINGTON_CONTRIBUTOR_NAME | empty | string | public contributor name for PR attribution |
| worker.function | --function | flag only: a per-run argument | empty | string | function to work on (func-bytes projects) |
| worker.generator | --generator | REDDINGTON_GENERATOR | empty | string | generator to claim (default: permute for a ROM project; for a func-bytes project the first generator its config declares, flags when it declares none); a func-bytes project may use only flags, author or seeds |
| worker.open | --open | flag only: it changes how the --functions file is read, so it goes with the file on the command line | empty | boolean | the --functions file is the pinned list of open functions (config work.open) |
| worker.process | --process | flag only: an explicit opt-in | empty | boolean | after submitting, run the trusted gate and publish an attributed PR |
| worker.submission_key | --submission-key | REDDINGTON_SUBMISSION_KEY | none (secret) | string, secret | runtime base64 Ed25519 seed (tests and local use; prefer --submission-key-file) |
| worker.verifier_seed | none | REDDINGTON_VERIFIER_SEED | none (secret) | string, secret | the trusted verifier's base64 Ed25519 seed; with it --process tells the server which functions were confirmed |
| worker.verifier_seed_file | none | REDDINGTON_VERIFIER_SEED_FILE | empty | string | a mode 600 file holding the trusted verifier's base64 Ed25519 seed (instead of REDDINGTON_VERIFIER_SEED) |

## reddington-worker keygen

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| worker.keygen_seed_file | --seed-file | flag only: a per-run argument: each key gets its own file | empty | string | keygen: the new file (mode 600) the Ed25519 seed is written to; an existing file is never replaced |

## reddington-x86gate

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| scaffold.build | --build | REDDINGTON_SCAFFOLD_BUILD | Win95 build | string | which build of the program |
| scaffold.flags | --flags | REDDINGTON_SCAFFOLD_FLAGS | the family's starting switches | string | compiler switches |
| scaffold.id | --id | flag only: a per-run argument | empty | string | repository name, for example simant-decomp |
| scaffold.owner | --owner | REDDINGTON_SCAFFOLD_OWNER | empty | string | the account that hosts the repository, for links |
| scaffold.prefix | --prefix | REDDINGTON_SCAFFOLD_PREFIX | empty | string | source file prefix: src/<prefix>_<address>.cpp |
| scaffold.publisher | --publisher | REDDINGTON_SCAFFOLD_PUBLISHER | empty | string | the game's publisher |
| scaffold.rights | --rights | REDDINGTON_SCAFFOLD_RIGHTS | empty | string | who holds the rights, for the disclaimer (default: the publisher) |
| scaffold.title | --title | flag only: a per-run argument | empty | string | the game's name |
| x86gate.candidates | --candidates | flag only: a per-run output path | tables/candidates.csv | string | the table of candidates |
| x86gate.check | --check | flag only: a per-run mode | empty | boolean | write nothing; exit 1 when the files are not current |
| x86gate.compiler | --compiler | flag only: it selects what the gate compares | empty | string | compiler profile, for example msvc-7.1; checked once against the target's Rich header. Empty runs the default profile of --obj-format |
| x86gate.compiler_dir | --compiler-dir | flag only: it selects what the gate compiles with | empty | string | root of the unpacked compiler |
| x86gate.compiler_program | --compiler-program | flag only: it selects what the gate compiles with | REDDINGTON_COMPILER_<PROFILE>, then the profile's programs under the compiler directory | string | the program that runs the compiler, original or an Anachron-R -r build |
| x86gate.csv | --csv | flag only: a per-run output path | empty | string | also write the gate table, for a repository's progress page |
| x86gate.dir | --dir | flag only: a per-run argument | empty | string | the game's folder, as installed (read only) |
| x86gate.end | --end | flag only: a per-run argument | empty | string | open: the address just past the code, 0x...; it bounds the last gap (default: code_end of the record) |
| x86gate.exe_name | --exe-name | flag only: a per-run argument | empty | string | the program's file name as the game ships it (default: the --target file's name) |
| x86gate.find_parents | --find-parents | flag only: a per-run mode | empty | boolean | open: read --target and mark each exception unwind funclet as matched with its parent function (lease = with-parent); nothing is left out of the list |
| x86gate.flags | --flags | flag only: a switch set holds characters (a colon in /Zc:x) that a variable list would split | empty | list | a switch set to try; repeat for several (default: the three the list uses most) |
| x86gate.flags_file | --flags-file | flag only: it selects the switch set the gate compares | .reddington/flags | string | switch override file, used when it exists |
| x86gate.flags_from_header | --flags-from-header | flag only: it selects what the gate compares | empty | boolean | take the switch set from the source header (flags=) instead of the function list |
| x86gate.from_zero | --from-zero | flag only: a per-run mode | empty | boolean | start from an image whose function ranges are zero-filled |
| x86gate.function | --function | flag only: a per-run argument | empty | string | name of the entry in the function list |
| x86gate.function_list | --functions | REDDINGTON_X86GATE_FUNCTION_LIST | empty | string | the function list of matched functions, .reddington/functions.toml |
| x86gate.functions | --functions | flag only: it selects what the gate compares, and a verify command inherits the environment | .reddington/functions.toml | string | path of the function list |
| x86gate.functions_sha256 | --functions-sha256 | flag only: a pin: it belongs to the command that verifies | empty | string | pinned SHA-256 of the function list; a different file is refused |
| x86gate.ghidra | --ghidra | REDDINGTON_X86GATE_GHIDRA | ghidra_functions.txt for map, none for scaffold | string | the function start list exported from Ghidra |
| x86gate.header | --header | flag only: a per-run argument | empty | string | open: a file with the comment that opens the list (default: a line naming this command) |
| x86gate.import_lib | --import-lib | flag only: it selects what the gate resolves against | empty | list | an import library (such as LIBW.LIB) that names a 16-bit program's calls into other modules; repeat for several |
| x86gate.include_dir | --include-dir | flag only: it selects what the gate compiles against | empty | list | a project include directory, relative to the working tree and inside it; repeat for several |
| x86gate.inline_csv | --inline-csv | flag only: a per-run output path | empty | string | also write the inline functions the compiler wrote that SAME functions proved equal to the target |
| x86gate.jobs | --jobs | REDDINGTON_X86GATE_JOBS | 2 | integer | functions checked at once (1 to 4; more is cut to 4) |
| x86gate.json | --json | flag only: a per-run mode | empty | boolean | write a machine-readable report instead of one line per function |
| x86gate.keep | --keep | REDDINGTON_X86GATE_KEEP | 3 | integer | how many matched functions to list per function |
| x86gate.keep_marks | --keep-marks | flag only: a per-run mode | empty | boolean | open: take the lease = with-parent marks from the file on disk instead of reading the program, so a check needs no program |
| x86gate.last | --last | flag only: a per-run argument | empty | string | open: a file of addresses (0x... first on a line, or a CSV with an address column) to list after all others |
| x86gate.last_note | --last-note | flag only: a per-run argument | empty | string | open: a file with the comment to put above the first of the --last entries; {count} and {bytes} are filled in |
| x86gate.lib | --lib | flag only: a per-run argument | empty | list | an OMF library; give it once per library |
| x86gate.matched | --matched | flag only: a per-run argument | empty | list | open: a function list of matched functions to leave out, such as .reddington/functions.toml; repeat for several |
| x86gate.max_masked | --max-masked | flag only: a gate strictness: the environment must not loosen a verdict | 0 | integer | how many fixup-covered bytes a SAME may contain |
| x86gate.max_rounds | --max-rounds | REDDINGTON_X86GATE_MAX_ROUNDS | 32 | integer | the most candidates of each function to try |
| x86gate.obj_format | --obj-format | flag only: it selects what the gate compares | empty | string | omf (Borland, the default) or coff (MSVC); a --compiler profile implies it |
| x86gate.out | --out | flag only: a per-run output path | empty | string | where the subcommand writes its output (a file or a new folder, see docs/X86-GATE.md) |
| x86gate.record | --record | flag only: a per-run argument | .reddington/scaffold.toml | string | open: the scaffold record to read prefix and code_end from, when the flags are not given |
| x86gate.refresh | --refresh | flag only: a per-run argument | empty | string | a scaffolded project: write the template's own files again from its record |
| x86gate.report | --report | flag only: a per-run output path | empty | string | also write the report to this file |
| x86gate.root | --root | REDDINGTON_X86GATE_ROOT | . | string | the working tree the list's source paths are relative to |
| x86gate.round | --round | flag only: a per-run argument | 0 | integer | which candidate of each function to write, from 0 |
| x86gate.rtl | --rtl | flag only: a per-run argument | empty | string | optional tables/rtl_symbols.csv: address,name of the run-time library's functions |
| x86gate.runner | --runner | flag only: it selects how the gate compiles | native | string | native or wine |
| x86gate.segment | --segment | flag only: a per-run argument | 0 | integer | the number of the code segment to search |
| x86gate.source_dir | --source-dir | flag only: a per-run argument | empty | string | open: for a 16-bit program, the repository folder its sources go in, such as src/simantw (default: src) |
| x86gate.src | --src | flag only: a per-run argument | empty | string | open: a source folder whose MATCH header lines (// 0x00401234 MATCH) name matched functions to leave out |
| x86gate.strict_paths | --strict-paths | flag only: a gate strictness: the environment must not loosen it | empty | boolean | require the function list and symbol map to be outside the working directory |
| x86gate.symbols | --symbols | flag only: it selects what the gate compares | empty | string | symbol map used to resolve calls and globals: TOML of names and addresses, or a 16-bit program's .SYM file |
| x86gate.symbols_from_names | --symbols-from-names | flag only: it selects what the gate compares | empty | boolean | resolve fixup targets named fn_XXXXXXXX or g_XXXXXXXX to that address |
| x86gate.symbols_sha256 | --symbols-sha256 | flag only: a pin: it belongs to the command that verifies | empty | string | pinned SHA-256 of the symbol map; a different file is refused |
| x86gate.table | --table | REDDINGTON_X86GATE_TABLE | empty | string | the project's table of trusted functions, tables/functions.csv |
| x86gate.target | --target | flag only: it selects what the gate compares | empty | string | path of the target PE executable |
| x86gate.with_matched | --with-matched | flag only: a per-run mode | empty | boolean | propose for matched functions too (to measure the generator) |

## Settings several commands share

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| shared.allow_http | --allow-http | REDDINGTON_ALLOW_HTTP | empty | boolean | accept a plain http server.url when its host is a loopback, private or link-local IP address, localhost or a name of one label (traffic is then unencrypted; results stay signed). Public hosts and names with dots need https |
| shared.compiler_dir | --compiler-dir | REDDINGTON_TOOLCHAIN_DIR | empty | string | root of the unpacked compiler |
| shared.contributor_key_file | --contributor-key-file | REDDINGTON_CONTRIBUTOR_KEY_FILE | <user state dir>/reddington/contributor-<server hash>.key | string | keep the contributor key and id in this file (mode 0600); without --use-keyring a default file is used |
| shared.functions_file | --functions | REDDINGTON_FUNCTIONS_FILE | empty | string | the pinned function list, outside the checkout |
| shared.http_timeout | --http-timeout | REDDINGTON_HTTP_TIMEOUT | 30s | duration | the time one HTTP request to the server or the PR host may take |
| shared.label | --label | REDDINGTON_CONTRIBUTOR_LABEL | empty | string | a short name (printable ASCII) the operator sees when approving, for example this machine |
| shared.poll_every | --poll-every | REDDINGTON_POLL_EVERY | 3s | duration | how often to ask whether the operator has approved |
| shared.project | --project | REDDINGTON_PROJECT_ID | empty | string | the project id to connect to |
| shared.project_config | --config | REDDINGTON_PROJECT_CONFIG (alias REDDINGTON_CONFIG) | empty | string | path of the project's .reddington/config.toml |
| shared.project_id | --project-id | REDDINGTON_PROJECT_ID | empty | string | the project id the server registered (default: the project config's id) |
| shared.server | --server | REDDINGTON_SERVER (alias REDDINGTON_SERVER_URL); file key server | empty | string | the Reddington server base URL (where a project config is read, its server URL is the default) |
| shared.submission_key_file | --submission-key-file | REDDINGTON_SUBMISSION_KEY_FILE | empty | string | path of a mode 600 file that holds the base64 Ed25519 submission seed (the seed itself is never a setting) |
| shared.symbols_file | --symbols | REDDINGTON_SYMBOLS_FILE | empty | string | the pinned symbol map, outside the tree (when the config names work.symbols) |
| shared.target | --target | REDDINGTON_TARGET | empty | string | path to your own copy of the target, a ROM or an executable (verified by the project's sha256 set, never copied) |
| shared.toolchain_dir | --toolchain-dir | REDDINGTON_TOOLCHAIN_DIR | empty | string | the pinned, unpacked compiler (toolchain) directory |
| shared.tree | --tree | REDDINGTON_TREE | empty | string | your checkout of the project; a key file may not lie inside it |
| shared.use_keyring | --use-keyring | REDDINGTON_USE_KEYRING | empty | boolean | keep and read the contributor and submission keys in the OS keyring (off by default: a key file or a variable is used) |
