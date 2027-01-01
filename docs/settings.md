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
- The landing bot's forge token comes from the mode 600 file named by --token-file, else the environment variable named by
  --token-env. It reaches only the forge and git, through the environment, and never a project tool, a command line, a log, a
  pull request or the ledger. The verifier's seed for refusals comes from the mode 600 file named by --verifier-seed-file.
- The submission key comes from --submission-key, REDDINGTON_SUBMISSION_KEY or a mode 600 --submission-key-file, the
  contributor key from --contributor-key-file (or the default key file), and the verifier seed from
  REDDINGTON_VERIFIER_SEED. The OS keyring is read only with --use-keyring. reddington-worker keygen --seed-file FILE
  makes a new seed file and prints its public key.
  Those variables hold the key itself, as they always did, and are marked secret below.

Mode 600 means owner-only. A credential file that another account can read is refused. On Linux and macOS that is any
group or other permission bit. On Windows, where a new file inherits its folder's ACL, it is a DACL that is not protected
or that allows anyone but you; the refusal names the icacls command that fixes it.

## Variable families

Two families of variables are not single settings:

| Variable | Meaning |
|---|---|
| REDDINGTON_COMPILER_<PROFILE> | the program that runs one compiler profile, the profile name in upper case with every other character an underscore (msc-7.0 is REDDINGTON_COMPILER_MSC_7_0) |
| REDDINGTON_ASSET_<NAME> | the token an asset manifest names with token_env; a manifest may name only this family, so no setting uses it |

## Container entrypoint variables

The worker image's entrypoint scripts read a few variables of their own and turn them into flags. They are not settings of a
command, and the commands ignore them: REDDINGTON_PROJECT_REPO, REDDINGTON_LOOP_SLEEP,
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
| tools.skip_refresh | none | REDDINGTON_SKIP_REFRESH | empty | boolean | do not refresh a scaffolded project's template files on the first run of a new version |

## reddington-assets

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| assets.dest | --dest | REDDINGTON_ASSETS_DEST | empty | string | directory the assets are stored in |
| assets.manifest | --manifest | REDDINGTON_ASSETS_MANIFEST | empty | string | path of the JSON asset manifest |
| assets.max_unpacked_bytes | --max-unpacked-bytes | REDDINGTON_ASSETS_MAX_UNPACKED_BYTES | 0 | integer | the most bytes one archive may unpack to (0: the built-in limit) |
| assets.only | --only | flag only: a per-run argument | empty | string | install only the asset with this name |
| assets.retries | --retries | REDDINGTON_ASSETS_RETRIES | 2 | integer | how many times a failed download is tried again |

## reddington-landing

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| landing.api_url | --api-url | REDDINGTON_LANDING_API_URL | empty | string | the forge's API base URL (required with --real); https, or http on loopback only |
| landing.base | --base | REDDINGTON_LANDING_BASE | main | string | the branch the pull request is made against |
| landing.batch | --batch | flag only: a per-run argument | empty | string | the output folder of reddington-x86gate rounds: accepted.csv and accepted/ (required) |
| landing.bot_email | --bot-email | REDDINGTON_LANDING_BOT_EMAIL | empty | string | the author and committer email of the bot's commits, a no-reply address (required) |
| landing.bot_name | --bot-name | REDDINGTON_LANDING_BOT_NAME | empty | string | the author and committer name of the bot's commits (required) |
| landing.branch_prefix | --branch-prefix | REDDINGTON_LANDING_BRANCH_PREFIX | reddington/landing | string | the start of the branch name; the release tag and a hash of the batch follow |
| landing.check_command | --check-command | REDDINGTON_LANDING_CHECK_COMMANDS | reddington-tools public-check --history, reddington-tools progress --status STATUS.md, reddington-tools function-list --check | list | a command of the project's required check, run locally before anything is pushed; repeat it, one per step of the project's check workflow |
| landing.check_name | --check-name | REDDINGTON_LANDING_CHECK_NAME | check | string | the name of the forge's required check, which must be green before the merge |
| landing.config_hash | --config-hash | REDDINGTON_LANDING_CONFIG_HASH | empty | string | the config hash of the project's registration on the coordinator (required with --real) |
| landing.credit_email | --credit-email | REDDINGTON_LANDING_CREDIT_EMAIL | empty | string | the public no-reply address on the Co-authored-by trailer (required) |
| landing.credit_login | --credit-login | REDDINGTON_LANDING_CREDIT_LOGIN | empty | string | the public forge login that fleet work is credited to (required) |
| landing.credit_name | --credit-name | REDDINGTON_LANDING_CREDIT_NAME | empty | string | the public name on the Co-authored-by trailer (required) |
| landing.family | --family | REDDINGTON_LANDING_FAMILY | empty | string | the compiler family whose fill bytes a tail is compared with: borland or msvc (required with --target) |
| landing.forge | --forge | REDDINGTON_LANDING_FORGE | github | string | the forge's API: github or gitea |
| landing.functions_file | --functions-file | REDDINGTON_LANDING_FUNCTIONS_FILE | .reddington/functions.toml | string | the project's matched function list, which landed functions are checked against |
| landing.limit | --limit | REDDINGTON_LANDING_LIMIT | 25 | integer | the most functions in one pull request; a source file moves whole |
| landing.open_file | --open-file | REDDINGTON_LANDING_OPEN_FILE | .reddington/open.toml | string | the project's open list, whose gaps say what follows each landed function |
| landing.poll | --poll | REDDINGTON_LANDING_POLL | 30s | duration | the wait between two looks at the forge's check |
| landing.project | --project | REDDINGTON_LANDING_PROJECT | empty | string | the project's public id, as the coordinator knows it (required) |
| landing.real | --real | flag only: an explicit opt-in: the environment must never switch on a real landing | empty | boolean | push the branch, open the pull request, merge it when the check is green and record refusals; without it the run stops after the local check |
| landing.release_tag | --release-tag | flag only: a per-run argument | empty | string | the Reddington release whose gate proved the batch, cited in the pull request (required) |
| landing.remote | --remote | REDDINGTON_LANDING_REMOTE | empty | string | the clone URL or path of the project's repository; it may not carry credentials (required) |
| landing.repo | --repo | REDDINGTON_LANDING_REPO | empty | string | the project's repository on the forge as owner/repo (required) |
| landing.retry_refused | --retry-refused | flag only: an explicit opt-in: a variable left set in the environment must never bring the refused units back | empty | boolean | plan units again whose functions the ledger holds as refused for this config hash; by default a real run skips them |
| landing.server_url | --server-url | REDDINGTON_LANDING_SERVER_URL | empty | string | the coordinator's base URL, where refusals are recorded (required with --real) |
| landing.src_dir | --src-dir | REDDINGTON_LANDING_SRC_DIR | src | string | the directory of the project's sources, relative to the repository |
| landing.status_command | --status-command | REDDINGTON_LANDING_STATUS_COMMAND | reddington-tools progress --status STATUS.md | string | the project's progress check; the instruction it prints for STATUS.md is applied until it passes |
| landing.status_file | --status-file | REDDINGTON_LANDING_STATUS_FILE | STATUS.md | string | the status file the progress tool checks |
| landing.symbols_file | --symbols-file | REDDINGTON_LANDING_SYMBOLS_FILE | .reddington/symbols.toml | string | the project's symbol map on the base branch, which the batch's accepted-symbols.toml is compared with; a project without the file holds no symbol |
| landing.target | --target | REDDINGTON_LANDING_TARGET | empty | string | the program the project matches, a 32-bit PE file, read to prove that a tail is linker fill; without it no tail is called padding |
| landing.timeout | --timeout | REDDINGTON_LANDING_TIMEOUT | 45m | duration | how long to wait for one commit's check before the pull request is left open |
| landing.token_env | --token-env | REDDINGTON_LANDING_TOKEN_ENV | empty | string | the NAME of the environment variable that holds the bot's forge token (the token itself is never a setting) |
| landing.token_file | --token-file | REDDINGTON_LANDING_TOKEN_FILE | empty | string | path of a mode 600 file that holds the bot's forge token (the token itself is never a setting) |
| landing.tool_timeout | --tool-timeout | REDDINGTON_LANDING_TOOL_TIMEOUT | 10m | duration | the longest one project tool or git command may run |
| landing.user_agent | --user-agent | REDDINGTON_LANDING_USER_AGENT | reddington-landing | string | the User-Agent sent to the forge |
| landing.verifier_seed_file | --verifier-seed-file | REDDINGTON_LANDING_VERIFIER_SEED_FILE | empty | string | a mode 600 file holding the project's trusted verifier's base64 Ed25519 seed, which signs refusals (required with --real) |
| landing.workdir | --workdir | REDDINGTON_LANDING_WORKDIR | empty | string | the bot's own working copy: an absent or empty directory, or the clone an earlier run made; it is reset on every run (required) |
| landing.write_command | --write-command | REDDINGTON_LANDING_WRITE_COMMANDS | reddington-tools function-list --write | list | a command that regenerates a generated file from the sources, run in the working copy in the order given and split on white space (repeat it; for example the open list) |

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

## reddington-release keygen

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| release.keygen_private_key | --private-key | flag only: a per-run argument: each key gets its own file | empty | string | the new owner-only file (mode 600, or on Windows a protected DACL for your account alone) the Ed25519 private key seed is written to; an existing file is never replaced (required) |
| release.keygen_public_key | --public-key | flag only: a per-run argument: each key gets its own file | empty | string | the new owner-only file the public key is written to, in base64; an existing file is never replaced (required) |

## reddington-release root-sign

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| release.root_sign_key | --root-key | flag only: a per-run argument | empty | string | the root key's private key file (required) |
| release.root_sign_key_id | --key-id | flag only: a per-run argument | empty | string | revoke or unblock: the key id of the release key |
| release.root_sign_new_key | --new-key | flag only: a per-run argument | empty | string | key-change: the new release public key file |
| release.root_sign_out | --out | flag only: a per-run argument | empty | string | the new file the statement is written to; the signature goes to the same name plus .sig (required) |
| release.root_sign_sequence | --sequence | flag only: a per-run argument | empty | integer | the statement's sequence number, exactly one above the last root-signed statement's (required) |
| release.root_sign_type | --type | flag only: a per-run argument | empty | string | key-change, revoke or unblock (required) |
| release.root_sign_version | --version | flag only: a per-run argument | empty | string | unblock: the version to unblock |

## reddington-release sign

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| release.sign_draft | --draft | flag only: a per-run argument | empty | string | the draft release JSON: version, sequence, clients and server_image; type, key_id and channel are filled in (required) |
| release.sign_key | --key | flag only: a per-run argument | empty | string | the release key's private key file, as keygen wrote it (required) |
| release.sign_out | --out | flag only: a per-run argument | empty | string | the new file the canonical release file is written to; the signature goes to the same name plus .sig (required) |

## reddington-release verify

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| release.verify_binary | --binary | flag only: a per-run argument | empty | list | a file to check against a tools release file by name and SHA-256 (repeatable) |
| release.verify_file | --file | flag only: a per-run argument | empty | string | the release file or root-signed statement to verify (required) |
| release.verify_installed | --installed | flag only: a per-run argument | 0.0.0 | string | the version to treat as installed; the release must be above it |
| release.verify_pre_releases | --pre-releases | flag only: a per-run argument | empty | boolean | verify as a client opted into pre-releases |
| release.verify_release_key | --release-key | flag only: a per-run argument | empty | string | the current release public key file (required for a release file) |
| release.verify_release_sequence | --release-sequence | flag only: a per-run argument | 0 | integer | the release sequence to treat as last accepted; the release must be above it |
| release.verify_root_key | --root-key | flag only: a per-run argument | empty | string | the root public key file (required for a client release or a root-signed statement; a tools release needs only --release-key) |
| release.verify_root_sequence | --root-sequence | flag only: a per-run argument | 0 | integer | the root sequence to treat as last applied; a statement must be exactly one above it |
| release.verify_signature | --signature | flag only: a per-run argument | empty | string | the detached signature file (default: --file plus .sig) |
| release.verify_zip | --zip | flag only: a per-run argument | empty | list | a client zip to check against the release file by name and SHA-256 (repeatable) |

## reddington-server

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| server.admin_timeout | --admin-timeout | REDDINGTON_SERVER_ADMIN_TIMEOUT | 10s | duration | how long one request of an admin subcommand (approve, deny, revoke, connections, contributors) may take |
| server.allow_http | --allow-http | REDDINGTON_ALLOW_HTTP; file key allow_http | empty | boolean | serve projects whose config names a plain http server.url on a private network, and let the coordinator clone a project from a plain http repo URL (traffic is then unencrypted) |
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

## reddington-tools

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| tools.branch | --branch | flag only: a per-run argument | gh-pages | string | publish-pages: the branch to publish on |
| tools.check | --check | flag only: a per-run mode | empty | boolean | function-list: exit 1 if the list differs from what the headers say (CI runs this) |
| tools.commit | --commit | flag only: a per-run argument | empty | string | progress: the commit id for the report (default: git HEAD) |
| tools.compiler | --compiler | flag only: a per-run argument | empty | string | function-list --module: the compiler profile the banner names (default: compiler of the module) |
| tools.dir | --dir | flag only: a per-run argument | empty | string | public-check: check a folder outside this repository, before importing it |
| tools.generated | --generated | flag only: a per-run argument | empty | string | progress: the time stamp for the report (default: now, UTC) |
| tools.ghidra | --ghidra | flag only: a per-run argument | empty | string | progress: the function start list exported from Ghidra (default: ghidra_functions.txt in the repository); another list belongs to another exe, so the tables do not apply |
| tools.history | --history | flag only: a per-run mode | empty | boolean | public-check: check every blob and commit message on every ref, and list the names and addresses in the history |
| tools.json | --json | flag only: a per-run mode | empty | boolean | progress: print the summary as JSON |
| tools.library_end | --library-end | flag only: a per-run argument | empty | string | progress: the last run-time library address, in hex; function starts after it are import thunks (default: the library start) |
| tools.library_start | --library-start | flag only: a per-run argument | empty | string | progress: the first run-time library address, in hex (default: code_end in .reddington/scaffold.toml) |
| tools.main_line | --main-line | flag only: a per-run argument | empty | string | progress: carve, the default (take out the run-time library functions the tables name, the scaffold's way) or union (count over the function starts of Ghidra and the tables together); default: main_line in .reddington/scaffold.toml |
| tools.message | --message | flag only: a per-run argument | chore: update progress data | string | publish-pages: the commit message |
| tools.module | --module | flag only: a per-run argument | empty | string | function-list: write the list of this program of .reddington/modules.toml (SIMANTW.EXE), from its sources, as segment:offset sorted by segment and offset; the default list is functions_NAME.toml |
| tools.open | --open | flag only: a per-run mode | empty | boolean | function-list: list the OPEN functions in place of the matched ones, for regress to score; needs --out |
| tools.out | --out | flag only: a per-run output path | empty | string | function-list: the list (default: .reddington/functions.toml in the repository) |
| tools.output | --output | flag only: a per-run output path | empty | string | progress: write the public progress report (JSON) here; nothing is written when there are problems |
| tools.pages_repo | --repo | flag only: a per-run argument | empty | string | publish-pages: the source repository, whose origin and git identity are used (default: the current one) |
| tools.prefix | --prefix | flag only: a per-run argument | empty | string | function-list: the project's file prefix, the tl of tl_00401000.cpp (default: prefix in .reddington/scaffold.toml) |
| tools.push | --push | flag only: an explicit opt-in: nothing may be published by default | empty | boolean | publish-pages: commit and push; without it nothing leaves this machine |
| tools.queue | --queue | flag only: a per-run argument | empty | string | progress: the work queue of the project's next tool (default: queue.csv in the tables folder) |
| tools.remote | --remote | flag only: a per-run argument | empty | string | publish-pages: the URL or path of the repository to publish to (default: the origin of the source repository) |
| tools.repo | --repo | flag only: a per-run argument | empty | string | public-check: run the git modes on this repository instead of the current one |
| tools.sha256 | --sha256 | flag only: a per-run mode | empty | boolean | function-list: print the SHA-256 of the list, the value to give reddington-x86gate --functions-sha256 by hand |
| tools.site | --site | flag only: a per-run argument | empty | string | publish-pages: the folder to publish (default: site in the repository) |
| tools.src | --src | flag only: a per-run argument | empty | string | function-list: the folder of the sources (default: src in the repository) |
| tools.staged | --staged | flag only: a per-run mode | empty | boolean | public-check: check only the files changed in the index (the pre-commit hook) |
| tools.status | --status | flag only: a per-run argument | empty | string | progress: the STATUS.md to check against the computed numbers |
| tools.symbol | --symbol | flag only: a per-run argument | source | string | function-list: source (name fn_ADDRESS only when the source mentions it) or multi (always, except for a function of a file with several functions whose source does not mention it) |
| tools.symbols_file | --symbols-file | flag only: a per-run argument | empty | string | function-list --module: the symbol file the banner names (default: orig/NAME.SYM) |
| tools.tables | --tables | flag only: a per-run argument | empty | string | progress: the folder with functions.csv and the others (default: tables in the repository; none when --ghidra is given) |
| tools.write | --write | flag only: a per-run mode | empty | boolean | function-list: write the list |

## reddington-verifier

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| verifier.api_url | --api-url | REDDINGTON_VERIFIER_API_URL | https://api.github.com | string | the forge's API address |
| verifier.base_commit | --base | flag only: a per-run argument | empty | string | check: the base commit, 40 hex digits |
| verifier.branch | --branch | REDDINGTON_VERIFIER_BRANCH | main | string | the branch a pull request must be against |
| verifier.compiler_dir | --compiler-dir | REDDINGTON_VERIFIER_COMPILER_DIR | empty | string | this host's unpacked compiler (required) |
| verifier.config | --config | REDDINGTON_VERIFIER_CONFIG | empty | string | the project's config.toml: its target and compiler pins and the gate switches of its verify_command (required) |
| verifier.cpus | --cpus | REDDINGTON_VERIFIER_CPUS | 4 | string | the container's processor limit |
| verifier.engine | --engine | REDDINGTON_VERIFIER_ENGINE | docker | string | the container program: docker or podman |
| verifier.functions_file | --functions-file | REDDINGTON_VERIFIER_FUNCTIONS_FILE | .reddington/functions.toml | string | the matched function list, read from the base branch |
| verifier.gate_command | --gate-command | REDDINGTON_VERIFIER_GATE_COMMAND | reddington-x86gate | string | the gate program inside the image |
| verifier.head_commit | --head | flag only: a per-run argument | empty | string | check: the head commit, 40 hex digits |
| verifier.image | --image | REDDINGTON_VERIFIER_IMAGE | empty | string | the container image that holds the gate, and Wine for a Windows compiler (required) |
| verifier.interval | --interval | REDDINGTON_VERIFIER_INTERVAL | 0s | duration | poll again after this long; 0 polls once |
| verifier.jobs | --jobs | REDDINGTON_VERIFIER_JOBS | 4 | integer | how many functions the gate compiles at once |
| verifier.memory | --memory | REDDINGTON_VERIFIER_MEMORY | 4g | string | the container's memory limit |
| verifier.open_file | --open-file | REDDINGTON_VERIFIER_OPEN_FILE | .reddington/open.toml | string | the open function list, read from the base branch; a project may have none |
| verifier.real | --real | flag only: an explicit opt-in: the environment must never switch on posting | empty | boolean | post the status, the comment and the label; without it a poll is a dry run that posts nothing and keeps no state |
| verifier.remote | --remote | REDDINGTON_VERIFIER_REMOTE | empty | string | the public clone URL of the project's repository; check also takes a local path (required) |
| verifier.repo | --repo | REDDINGTON_VERIFIER_REPO | empty | string | the project's repository on the forge as owner/repo (required to poll) |
| verifier.state | --state | REDDINGTON_VERIFIER_STATE | empty | string | the state file: answered heads, authors, limits and blocks (required to poll) |
| verifier.symbols_file | --symbols-file | REDDINGTON_VERIFIER_SYMBOLS_FILE | .reddington/symbols.toml | string | the symbol map, read from the base branch; a project may have none |
| verifier.target | --target | REDDINGTON_VERIFIER_TARGET | empty | string | this host's copy of the target executable (required) |
| verifier.timeout | --timeout | REDDINGTON_VERIFIER_TIMEOUT | 2h | duration | the longest one gate run may take; a pull request that passes it is refused |
| verifier.token_file | --token-file | REDDINGTON_VERIFIER_TOKEN_FILE | empty | string | the mode 600 file that holds the forge token (required to poll) |
| verifier.user | --user | REDDINGTON_VERIFIER_USER | 10001:10001 | string | the user and group the gate runs as inside the container |
| verifier.work_dir | --work-dir | REDDINGTON_VERIFIER_WORK_DIR | empty | string | a directory of the verifier's own for its clone and its job directories (required) |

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
| worker.generator | --generator | REDDINGTON_GENERATOR | empty | string | generator to claim (default: permute for a ROM project; for a func-bytes project the first generator its config declares, flags when it declares none); a func-bytes project may use only flags, author, seeds or permute |
| worker.open | --open | flag only: it changes how the --functions file is read, so it goes with the file on the command line | empty | boolean | the --functions file is the pinned list of open functions (config work.open) |
| worker.process | --process | flag only: an explicit opt-in | empty | boolean | after submitting, run the trusted gate and publish an attributed PR |
| worker.submission_key | --submission-key | REDDINGTON_SUBMISSION_KEY | none (secret) | string, secret | runtime base64 Ed25519 seed (tests and local use; prefer --submission-key-file) |
| worker.verifier_seed | none | REDDINGTON_VERIFIER_SEED | none (secret) | string, secret | the trusted verifier's base64 Ed25519 seed; with it --process tells the server which functions were confirmed |
| worker.verifier_seed_file | none | REDDINGTON_VERIFIER_SEED_FILE | empty | string | a mode 600 file holding the trusted verifier's base64 Ed25519 seed (instead of REDDINGTON_VERIFIER_SEED) |

## reddington-worker keygen

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| worker.keygen_seed_file | --seed-file | flag only: a per-run argument: each key gets its own file | empty | string | keygen: the new owner-only file (mode 600, or on Windows a protected DACL for your account alone) the Ed25519 seed is written to; an existing file is never replaced |

## reddington-x86gate

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| scaffold.add | --add | flag only: a per-run argument | empty | string | a repository with versions: add each --program to the version --game-version names |
| scaffold.build | --build | REDDINGTON_SCAFFOLD_BUILD | Win95 build | string | which build of the program |
| scaffold.flags | --flags | REDDINGTON_SCAFFOLD_FLAGS | the family's starting switches | string | compiler switches |
| scaffold.game_version | --game-version | flag only: a per-run argument | empty | string | the release the programs belong to, which names its folder below targets/ |
| scaffold.game_version_title | --game-version-title | flag only: a per-run argument | empty | string | the version's title on the page |
| scaffold.id | --id | flag only: a per-run argument | empty | string | repository name, for example simant-decomp |
| scaffold.migrate | --migrate | flag only: a per-run argument | empty | string | a repository that keeps its files at the top: move them into the version folders and leave the changes uncommitted |
| scaffold.owner | --owner | REDDINGTON_SCAFFOLD_OWNER | empty | string | the account that hosts the repository, for links |
| scaffold.prefix | --prefix | REDDINGTON_SCAFFOLD_PREFIX | empty | string | source file prefix: src/<prefix>_<address>.cpp |
| scaffold.program | --program | flag only: a per-run argument | empty | list | another program of the repository, as EXE,title=TITLE,prefix=P,compiler=ID,ghidra=LIST with optional flags=SWITCHES and name=NAME (its file name, or its path below the program's folder as a survey writes it); its files go below targets/VERSION/P/; repeat for several |
| scaffold.publisher | --publisher | REDDINGTON_SCAFFOLD_PUBLISHER | empty | string | the program's publisher |
| scaffold.rights | --rights | REDDINGTON_SCAFFOLD_RIGHTS | empty | string | who holds the rights, for the disclaimer (default: the publisher) |
| scaffold.title | --title | flag only: a per-run argument | empty | string | the program's name |
| x86gate.add_symbols | --add-symbols | flag only: it writes a file of the project | empty | boolean | keep: add to --symbols the names a library (--lib) or another matched source proves, where the target agrees |
| x86gate.addresses | --addresses | flag only: a per-run argument | empty | string | lint: the addresses of the program's code and data, LOW-HIGH in hexadecimal; no source may write one as a number |
| x86gate.also | --also | flag only: it depends on the program | empty | list | search: another switch set some of the program's files were built with; a function is searched under the one its drafts come nearest with; repeat for several |
| x86gate.any_meaning | --any-meaning | flag only: a mode of one run | empty | boolean | sweep: search with every rewrite from the start, run all the passes and name the near misses |
| x86gate.callees | --callees | flag only: a per-run mode | empty | boolean | libmatch: also name the functions below the 8-byte floor that a named library function calls |
| x86gate.candidate | --candidate | flag only: a per-run argument | empty | list | keep, score, diff, cleanups, unjump: a source, or a folder of sources, each headed with the function it describes; repeat for several |
| x86gate.candidates | --candidates | flag only: a per-run output path | tables/candidates.csv | string | the table of candidates |
| x86gate.check | --check | flag only: a per-run mode | empty | boolean | write nothing; exit 1 when the files are not current |
| x86gate.check_kind | --check-kind | flag only: a per-run argument | empty | string | libmatch --check: keep only the rows of the table whose kind column is this, such as function |
| x86gate.check_table | --check | flag only: a per-run argument | empty | string | libmatch: check that every function found is a row of this table (address,name) at the same address with the same name; rows only the table has are allowed. Prints OK or DIFFERENT; exit 0, 1, or 2 when an input cannot be read |
| x86gate.classes | --classes | flag only: a per-run argument | empty | string | seeds: the methods.csv a classes run wrote; a getter, setter, store or constant it names is drafted as the method's definition against the class header instead of a struct of its own |
| x86gate.close | --close | REDDINGTON_X86GATE_CLOSE | 10 | integer | search and nearmiss: the largest distance from the target that is a near miss |
| x86gate.compiler | --compiler | flag only: it selects what the gate compares | empty | string | compiler profile, for example msvc-7.1; checked once against the target's Rich header. Empty runs the default profile of --obj-format |
| x86gate.compiler_dir | --compiler-dir | flag only: it selects what the gate compiles with | empty | string | root of the unpacked compiler |
| x86gate.compiler_kind | --compiler-kind | flag only: it selects what the gate compiles with | auto | string | auto, recompiled or original: whether the compiler program is an Anachron-R build; auto reads its hash and then its marker strings, so a wrapper script around a recompiled compiler needs recompiled |
| x86gate.compiler_program | --compiler-program | flag only: it selects what the gate compiles with | REDDINGTON_COMPILER_<PROFILE>, then the profile's programs under the compiler directory | string | the program that runs the compiler, original or an Anachron-R -r build |
| x86gate.csv | --csv | flag only: a per-run output path | empty | string | also write the gate table, for a repository's progress page |
| x86gate.depth | --depth | flag only: a per-run argument | 0 | integer | search: try every rewrite, and combinations this deep, on each draft instead of random ones; leaves out the random search, so it is refused together with a --shake above 0, given as the flag or as REDDINGTON_X86GATE_SHAKE |
| x86gate.dir | --dir | flag only: a per-run argument | empty | string | the program's folder, as installed (read only) |
| x86gate.donor | --donor | flag only: a per-run argument | empty | list | another project's matched functions for twins and the twin passes of rounds, as PROJECTDIR=TARGET; repeatable; rounds then implies --twins |
| x86gate.draft_dirs | --draft-dir | flag only: a per-run argument | empty | list | search: a folder whose NAME.c is a further draft of the listed function NAME; repeatable |
| x86gate.draft_unknown | --draft-unknown | flag only: an approximated draft is asked for by hand | empty | boolean | adopt: also write functions that read values the decompiler has no source for, marked approximated, which keep refuses |
| x86gate.drafts | --drafts | flag only: a per-run argument | empty | string | nearmiss: a function list of first drafts; those of the near misses go into the new list too |
| x86gate.end | --end | flag only: a per-run argument | empty | string | open: the address just past the code, 0x...; it bounds the last gap (default: code_end of the record) |
| x86gate.exe_name | --exe-name | flag only: a per-run argument | empty | string | the program's file name as it is shipped (default: the --target file's name) |
| x86gate.expect_moved | --expect-moved | flag only: a gate strictness: the environment must not loosen a verdict | empty | string | regress: a file of [[moved]] name and address entries whose SAME-MOVED verdict does not make the exit code 4; needs --moved-blocks |
| x86gate.fails_csv | --fails-csv | flag only: a per-run output path | empty | string | also write the listed functions that do not pass (tables/check_fail.csv, which the progress figures read) |
| x86gate.find_parents | --find-parents | flag only: a per-run mode | empty | boolean | open: read --target and mark each exception unwind funclet as matched with its parent function (lease = with-parent); nothing is left out of the list |
| x86gate.flags | --flags | flag only: a switch set holds characters (a colon in /Zc:x) that a variable list would split | empty | list | a switch set to try; repeat for several (default: the three the list uses most) |
| x86gate.flags_file | --flags-file | flag only: it selects the switch set the gate compares | .reddington/flags | string | switch override file, used when it exists |
| x86gate.flags_from_header | --flags-from-header | flag only: it selects what the gate compares | empty | boolean | take the switch set from the source header (flags=) instead of the function list |
| x86gate.floor | --floor | flag only: a floor is given by hand for one run, so no other run takes it up | 10 | integer | keep: the percent of the target's bytes a first attempt needs right (10, the least there is, to 100) |
| x86gate.from | --from | flag only: a per-run argument | empty | string | adopt: the folder of another project's decompiled C, one function in each .c file |
| x86gate.from_library | --from-library | flag only: a per-run mode | empty | boolean | relink: take the run-time library from the compiler's files, not from the program |
| x86gate.from_zero | --from-zero | flag only: a per-run mode | empty | boolean | start from an image whose function ranges are zero-filled |
| x86gate.function | --function | flag only: a per-run argument | empty | string | name of the entry in the function list |
| x86gate.function_list | --functions | REDDINGTON_X86GATE_FUNCTION_LIST | empty | string | the function list of matched functions, .reddington/functions.toml |
| x86gate.functions | --functions | flag only: it selects what the gate compares, and a verify command inherits the environment | .reddington/functions.toml | string | path of the function list |
| x86gate.functions_sha256 | --functions-sha256 | flag only: a pin: it belongs to the command that verifies | empty | string | pinned SHA-256 of the function list; a different file is refused |
| x86gate.furthest | --furthest | REDDINGTON_X86GATE_FURTHEST | 45 | integer | search: the largest distance from the target a draft is worth searching from |
| x86gate.ghidra | --ghidra | REDDINGTON_X86GATE_GHIDRA | ghidra_functions.txt for map, none for scaffold | string | the function start list exported from Ghidra |
| x86gate.graft | --graft | flag only: a per-run output folder | empty | string | similar --runs: write into this folder, for each open function, the sources of its donors under its name |
| x86gate.header | --header | flag only: a per-run argument | empty | string | open: a file with the comment that opens the list (default: a line naming this command) |
| x86gate.hold | --hold | flag only: a per-run argument | empty | list | search and rounds: LOW-HIGH, hexadecimal addresses from LOW up to, not including, HIGH that are not worked on; repeatable |
| x86gate.import_def | --import-def | flag only: it selects what the gate resolves against | empty | list | a .def file naming what a 32-bit program imports from one DLL by ordinal, holding only the names used; repeat for several |
| x86gate.import_lib | --import-lib | flag only: it selects what the gate resolves against | empty | list | an import library (such as LIBW.LIB) that names a 16-bit program's calls into other modules; repeat for several |
| x86gate.include_dir | --include-dir | flag only: it selects what the gate compiles against | empty | list | a project include directory, relative to the working tree and inside it; repeat for several |
| x86gate.include_prefix | --include-prefix | flag only: a per-run argument | classes | string | classes: the folder below include/ that holds the class headers, so a source includes <prefix>/Name.h |
| x86gate.inline_csv | --inline-csv | flag only: a per-run output path | empty | string | also write the inline functions the compiler wrote that SAME functions proved equal to the target |
| x86gate.into | --into | flag only: a per-run argument | empty | string | a project's source folder to copy the accepted sources into; a file there is never replaced |
| x86gate.jobs | --jobs | REDDINGTON_X86GATE_JOBS | 2 | integer | functions checked at once (1 to 4; more is cut to 4) |
| x86gate.json | --json | flag only: a per-run mode | empty | boolean | write a machine-readable report instead of one line per function |
| x86gate.keep | --keep | REDDINGTON_X86GATE_KEEP | 3 | integer | how many matched functions to list per function |
| x86gate.keep_marks | --keep-marks | flag only: a per-run mode | empty | boolean | open: take the lease = with-parent marks from the file on disk instead of reading the program, so a check needs no program |
| x86gate.keep_meaning | --keep-meaning | flag only: a per-run mode | empty | boolean | search: use only the rewrites that cannot change what a function does, and take out what a search leaves behind (x + 0, x * 1), so that the nearest spelling can be kept as a draft; the gate still judges every byte |
| x86gate.label | --label | flag only: a per-run argument | run-time library | string | libmatch: what the library is called in the summary line, such as MFC |
| x86gate.last | --last | flag only: a per-run argument | empty | string | open: a file of addresses (0x... first on a line, or a CSV with an address column) to list after all others |
| x86gate.last_note | --last-note | flag only: a per-run argument | empty | string | open: a file with the comment to put above the first of the --last entries; {count} and {bytes} are filled in |
| x86gate.learn | --learn | flag only: it depends on the program | empty | list | search, adopt, draft, shapes: a folder of the project's sources; what its MATCH files and headers declare is used; repeat for several |
| x86gate.learned_header | --learned-header | flag only: a run that writes into a header of the project is asked for by hand | empty | string | sweep: the header, inside the project, given each declaration of --learn that every matched function using it is still SAME with |
| x86gate.lib | --lib | flag only: a per-run argument | empty | list | a library; give it once per library (COFF archives or OMF libraries; for a 16-bit program, OMF) |
| x86gate.lift | --lift | flag only: a per-run mode | empty | boolean | also lift whole functions to candidate source (branches, calls, locals); use with a larger --max-rounds |
| x86gate.matched | --matched | flag only: a per-run argument | empty | list | open: a function list of matched functions to leave out, such as .reddington/functions.toml; repeat for several |
| x86gate.max_masked | --max-masked | flag only: a gate strictness: the environment must not loosen a verdict | 0 | integer | how many fixup-covered bytes a SAME may contain |
| x86gate.max_rounds | --max-rounds | REDDINGTON_X86GATE_MAX_ROUNDS | 32 | integer | the most candidates of each function to try |
| x86gate.min_score | --min-score | REDDINGTON_X86GATE_MIN_SCORE | 60 | integer | basedon: the least score, in percent, of the matched function a draft is written from |
| x86gate.moved_blocks | --moved-blocks | flag only: a gate strictness: the environment must not loosen a verdict | empty | boolean | compare a function that is not SAME again, following blocks a tool moved after linking; an equal one is SAME-MOVED, never SAME, and exits 4 |
| x86gate.name_address | --address | flag only: a per-run argument | empty | string | name: the function's address, for a source with several functions |
| x86gate.name_as | --as | flag only: a per-run argument | empty | string | name: the guessed name |
| x86gate.name_confidence | --confidence | flag only: a per-run argument | empty | string | name: how sure the name is: high, medium or low |
| x86gate.name_from | --from | flag only: a per-run argument | empty | string | name: where the name came from: EXE, TRACE or GUESS |
| x86gate.name_list | --list | flag only: a per-run mode | empty | boolean | name: print the guessed names of the sources under --src (default src) |
| x86gate.name_source | --source | flag only: a per-run argument | empty | string | name: the source whose function is named |
| x86gate.no_src | --none | flag only: a per-run mode | empty | boolean | relink: link with no source at all, to check the link itself |
| x86gate.note | --note | flag only: a per-run argument | empty | string | keep: what still differs, written on the OPEN line of a source that does not match |
| x86gate.obj_format | --obj-format | flag only: it selects what the gate compares | empty | string | omf (Borland, the default) or coff (MSVC); a --compiler profile implies it |
| x86gate.only_src | --only-src | flag only: a per-run mode | empty | boolean | relink: check the sources against the program without linking |
| x86gate.open_drafted | --drafted | flag only: a per-run mode | empty | boolean | open: a 16-bit program: list only the functions that have a source already, with its header's switches |
| x86gate.operator_new | --operator-new | flag only: a per-run argument | empty | list | classes: the address of operator new in a program that links the run-time library statically and exports no name for it; repeat for several. Without it no class size is read from the code |
| x86gate.out | --out | flag only: a per-run output path | empty | string | where the subcommand writes its output (a file or a new folder, see docs/X86-GATE.md) |
| x86gate.passes | --passes | flag only: a per-run argument | 1 | integer | sweep: the most rounds, each with its own seed; it stops when a round writes nothing |
| x86gate.record | --record | flag only: a per-run argument | .reddington/scaffold.toml | string | open: the scaffold record to read prefix and code_end from, when the flags are not given |
| x86gate.refresh | --refresh | flag only: a per-run argument | empty | string | a scaffolded project: write the template's own files again from its record |
| x86gate.report | --report | flag only: a per-run output path | empty | string | also write the report to this file |
| x86gate.retarget | --retarget | flag only: a per-run mode | empty | boolean | twins: also move a matched source onto functions with its instructions but other offsets and sizes |
| x86gate.root | --root | REDDINGTON_X86GATE_ROOT | . | string | the working tree the list's source paths are relative to |
| x86gate.round | --round | flag only: a per-run argument | 0 | integer | which candidate of each function to write, from 0 |
| x86gate.rtl | --rtl | flag only: a per-run argument | empty | string | optional tables/rtl_symbols.csv: address,name of the run-time library's functions |
| x86gate.run | --run | flag only: a per-run argument | empty | list | nearmiss: the folder a search wrote; repeat for several |
| x86gate.runner | --runner | flag only: it selects how the gate compiles | native | string | native or wine |
| x86gate.runs | --runs | flag only: a per-run mode | 0 | integer | similar: list the stretches of at least this many instructions that open functions share with others |
| x86gate.scores | --scores | flag only: a per-run output path | empty | string | also record each function's score in this table (tables/scores.csv), and the hand-written sign of each assembly source in asm.csv beside it |
| x86gate.seed | --seed | flag only: a per-run argument | 1 | integer | search: starts the random choices; the same seed and drafts give the same result |
| x86gate.segment | --segment | flag only: a per-run argument | 0 | integer | the number of the code segment to search |
| x86gate.shake | --shake | REDDINGTON_X86GATE_SHAKE | 3000 | integer | search: when random changes have given up on a near miss, how many spellings in a row may bring no progress while every change is made in order; 0 leaves that out. Part of the random search, so a value above 0 from the flag or from this variable is refused together with --depth; the default is not |
| x86gate.shard | --shard | flag only: a per-run argument | 0/1 | string | the part of the functions this process takes, i/n with i from 0; one process compiles one file at a time |
| x86gate.solved | --solved | flag only: a per-run argument | empty | list | port: a function list of another program or release whose sources are tried on this one; repeat for several |
| x86gate.source_dir | --source-dir | flag only: a per-run argument | empty | string | open: for a 16-bit program, the repository folder its sources go in, such as src/simantw (default: src) |
| x86gate.src | --src | flag only: a per-run argument | empty | string | open: a source folder whose MATCH header lines (// 0x00401234 MATCH) name matched functions to leave out |
| x86gate.stores | --stores | flag only: a per-run argument | signatures | string | identify, survey: the directory of signature stores, one directory per toolset; unset, also tried beside the program |
| x86gate.strict_paths | --strict-paths | flag only: a gate strictness: the environment must not loosen it | empty | boolean | require the function list and symbol map to be outside the working directory |
| x86gate.suggest_symbols | --suggest-symbols | flag only: it only adds report lines | empty | boolean | after a verdict that is not SAME, print the address the target implies for each name the symbol map lacks; the verdict does not change |
| x86gate.sweep_drafts | --drafts | flag only: a per-run argument | empty | list | sweep: a folder of drafts, each headed with its function, to start from; repeat for several |
| x86gate.symbols | --symbols | flag only: it selects what the gate compares | empty | string | symbol map used to resolve calls and globals: TOML of names and addresses, or a 16-bit program's .SYM file |
| x86gate.symbols_from_names | --symbols-from-names | flag only: it selects what the gate compares | empty | boolean | resolve fixup targets named fn_XXXXXXXX or g_XXXXXXXX to that address |
| x86gate.symbols_sha256 | --symbols-sha256 | flag only: a pin: it belongs to the command that verifies | empty | string | pinned SHA-256 of the symbol map; a different file is refused |
| x86gate.system_header | --system-header | flag only: a per-run argument | empty | list | adopt of a 16-bit program: a system header of the compiler's time, such as WINDOWS.H; a draft calls what it declares by its own name and includes it; repeatable |
| x86gate.table | --table | REDDINGTON_X86GATE_TABLE | empty | string | the project's table of trusted functions, tables/functions.csv |
| x86gate.target | --target | flag only: it selects what the gate compares | empty | string | path of the target PE executable |
| x86gate.tries | --tries | REDDINGTON_X86GATE_TRIES | 600 | integer | search: how many spellings in a row may bring no progress before a function is given up |
| x86gate.twins | --twins | flag only: a per-run mode | empty | boolean | after the seed rounds, rewrite matched sources onto functions whose code differs only in addresses, until none is new |
| x86gate.types | --types | flag only: a per-run argument | empty | string | adopt: the header with that project's types, prototypes and globals |
| x86gate.verify_format | --verify-format | flag only: a per-run mode | empty | boolean | symbols: check the file named by --out as text and print its SHA-256; needs no program |
| x86gate.with_matched | --with-matched | flag only: a per-run mode | empty | boolean | propose for matched functions too (to measure the generator) |
| x86gate.write | --write | flag only: a per-run output path | empty | string | libmatch: write the table of address,name here |
| x86gate.write_store | --write-store | flag only: a per-run output path | empty | string | libmatch: write the signature store of each library into this directory (names, lengths, relocation positions and hashes, no bytes); no target is needed |

## Settings several commands share

| Setting | Flag | Variable | Default | Type | Description |
|---|---|---|---|---|---|
| shared.allow_http | --allow-http | REDDINGTON_ALLOW_HTTP | empty | boolean | accept a plain http server.url when its host is a loopback, private or link-local IP address, localhost or a name of one label (traffic is then unencrypted; results stay signed). Public hosts and names with dots need https |
| shared.compiler_dir | --compiler-dir | REDDINGTON_TOOLCHAIN_DIR | empty | string | root of the unpacked compiler |
| shared.contributor_key_file | --contributor-key-file | REDDINGTON_CONTRIBUTOR_KEY_FILE | <user state dir>/reddington/contributor-<server hash>.key | string | keep the contributor key and id in this owner-only file (mode 0600, or on Windows a protected DACL for your account alone); without --use-keyring a default file is used |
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
