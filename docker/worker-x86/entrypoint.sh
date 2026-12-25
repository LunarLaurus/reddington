#!/bin/sh
# Entrypoint of the Reddington x86 worker container.
#
# Required environment:
#   REDDINGTON_SERVER_URL      coordinator URL (https://..., or http://... with REDDINGTON_ALLOW_HTTP=true on a private network)
#   REDDINGTON_ALLOW_HTTP      true lets the worker reach a plain http coordinator on a loopback, private or link-local address
#   REDDINGTON_PROJECT_REPO    public project repository URL to clone
#   REDDINGTON_CONTRIBUTOR_ID  public contributor id recorded in the ledger (not needed when the project requires contributor keys:
#                              the server assigns the id)
#   REDDINGTON_SUBMISSION_KEY  base64 Ed25519 seed, or REDDINGTON_SUBMISSION_KEY_FILE
#                              naming a file that holds it (for example a Docker secret)
# Optional:
#   REDDINGTON_PROJECT_ID      overrides the project id in the config
#   REDDINGTON_CONFIG          the project config file (default: /data/config.toml, else .reddington/config.toml of the checkout)
#   REDDINGTON_LOOP_SLEEP      seconds to wait between worker runs; 0 runs once and exits (default 60)
#   REDDINGTON_GENERATOR       generator for open functions: flags (the default) or seeds (permute and solve kinds are not allowed for a func-bytes project)
#   REDDINGTON_FUNCTION_BATCH  most open functions to work on per cycle (default 20)
#   REDDINGTON_OPEN_ORDER      largest or smallest gap first (default: smallest for seeds, largest otherwise; see open-loop.sh)
#   REDDINGTON_CONTRIBUTOR_KEY_FILE  where the contributor key and id live (default /data/contributor.key); needed only when the
#                              project requires contributor keys (see contributor.sh). Exit 64 if it is required and missing
#   REDDINGTON_NICE            niceness the whole loop runs at (default 19, the lowest priority; 0 turns it off)
#   Compiler (see compiler.sh): a compiler staged in /data/compiler is used as it is; otherwise REDDINGTON_ASSET_MANIFEST (or
#   /data/assets.json; never the project checkout's) and REDDINGTON_COMPILER_ASSET make the entrypoint fetch it
#   with reddington-assets; REDDINGTON_COMPILER_SUBDIR (default BC45) and the token variable named by the manifest.
#
# Which commit: the one the coordinator serves. Before every cycle the tree is moved to the base commit of the coordinator's
# signed manifest and its lists are checked against the SHA-256 digests served with it (see checkout.sh), so a landing that moves
# the base is followed without a restart. REDDINGTON_PROJECT_REF is no longer read: the start stops when it is set.
#
# A project whose config names an open list (work.open) runs in function mode: each cycle walks .reddington/open.toml (see
# open-loop.sh) and runs the worker once per function the coordinator still offers. That mode needs REDDINGTON_PROJECT_ID,
# the id the coordinator registered the project under, and the target executable staged as /data/target.
#
# The container has no OS keychain, so the submission key comes from the
# environment, which internal/worker/keys.go reads (EnvKey). The key is never
# printed and never written to disk by this script.
set -eu

# Run the whole loop at low priority, once: the re-executed copy sees ENTRYPOINT_NICED.
if [ -z "${ENTRYPOINT_NICED:-}" ]; then
    case "${REDDINGTON_NICE:-19}" in
        ''|*[!0-9]*) echo "entrypoint: error: REDDINGTON_NICE must be a whole number from 0 to 19" >&2; exit 64 ;;
    esac
    if [ "${REDDINGTON_NICE:-19}" -gt 19 ]; then
        echo "entrypoint: error: REDDINGTON_NICE must be a whole number from 0 to 19" >&2
        exit 64
    fi
    if [ "${REDDINGTON_NICE:-19}" -gt 0 ] && command -v nice >/dev/null 2>&1; then
        ENTRYPOINT_NICED=1 exec nice -n "${REDDINGTON_NICE:-19}" "$0" "$@"
    fi
fi

DATA=/data
TREE="$DATA/tree"
PIDFILE=/tmp/entrypoint.pid

fail() {
    echo "entrypoint: error: $*" >&2
    exit 64
}

# The contributor name and the submission key are asked for later (require_worker_credentials in contributor.sh): a project that
# requires contributor keys needs neither, and then the project key must not be loaded at all.
missing=""
for name in REDDINGTON_SERVER_URL REDDINGTON_PROJECT_REPO; do
    eval "value=\${$name:-}"
    [ -n "$value" ] || missing="$missing $name"
done
[ -z "$missing" ] || fail "required variable(s) not set:$missing (see docs/DEPLOYMENT-X86.md)"

case "$REDDINGTON_SERVER_URL" in
    https://*|http://localhost*|http://127.0.0.1*) ;;
    http://*)
        # The worker checks that the host is on a private network (config.HTTPHostAllowed); here only the opt-in is checked.
        case "${REDDINGTON_ALLOW_HTTP:-}" in
            1|true|TRUE|True|yes) ;;
            *) fail "REDDINGTON_SERVER_URL is plain http: set REDDINGTON_ALLOW_HTTP=true for a coordinator on a private" \
                "network, or use https://" ;;
        esac ;;
    *) fail "REDDINGTON_SERVER_URL must start with https:// (or http:// with REDDINGTON_ALLOW_HTTP=true on a private network)" ;;
esac
# shellcheck disable=SC2153
case "$REDDINGTON_PROJECT_REPO" in
    https://*) ;;
    *) fail "REDDINGTON_PROJECT_REPO must be an https:// URL" ;;
esac
# The commit to work from is the coordinator's, never a setting: an old setting that named one is refused, not ignored.
[ -z "${REDDINGTON_PROJECT_REF:-}" ] || fail "REDDINGTON_PROJECT_REF is no longer read: the coordinator serves the commit to" \
    "work from in its signed manifest. Unset it (see docs/DEPLOYMENT-X86.md)."

[ -w "$DATA" ] || fail "$DATA is not writable; mount a volume there"

mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME" "$XDG_STATE_HOME"

# Wine prefix: copy the build-time seed into the volume once.
if [ ! -f "$WINEPREFIX/system.reg" ]; then
    echo "entrypoint: creating the Wine prefix in $WINEPREFIX from the image seed"
    mkdir -p "$WINEPREFIX"
    cp -a "$WINESEED/." "$WINEPREFIX/"
fi

# The target executable is never fetched and never in the image: the operator copies their own WIDGET.EXE to /data/target. The
# worker checks its SHA-256 against the config's [target] list before it scores anything.
if [ ! -e "$DATA/target" ]; then
    echo "entrypoint: warning: $DATA/target is missing; stage your own copy of the target executable" >&2
fi
if [ ! -x /usr/local/bin/reddington-x86gate ]; then
    echo "entrypoint: warning: this image was built without reddington-x86gate; rebuild after the gate lands" >&2
fi

# Project checkout (public repository only; no credentials are used). It is cloned once here; every cycle then moves it to the
# coordinator's base commit and checks its lists (sync_tree in run_once), because a landing moves the base.
# shellcheck disable=SC1091
. /usr/local/bin/checkout.sh
checkout_tree "$REDDINGTON_PROJECT_REPO" "$TREE"
# The project config: the host's own (REDDINGTON_CONFIG, or /data/config.toml), else the checkout's.
# shellcheck disable=SC1091
. /usr/local/bin/config.sh
resolve_config

# The compiler: staged in the volume, or fetched by reddington-assets. Stops the start with a clear error when there is none.
# shellcheck disable=SC1091
. /usr/local/bin/compiler.sh
resolve_compiler

# A project that requires contributor keys needs the key file made once by `reddington-worker connect` (see contributor.sh).
# shellcheck disable=SC1091
. /usr/local/bin/contributor.sh
check_contributor_key
require_worker_credentials

echo "$$" > "$PIDFILE"
sleep_seconds="${REDDINGTON_LOOP_SLEEP:-60}"
case "$sleep_seconds" in
    ''|*[!0-9]*) fail "REDDINGTON_LOOP_SLEEP must be a whole number of seconds" ;;
esac

# shellcheck disable=SC1091
. /usr/local/bin/open-loop.sh

run_once() {
    # The tree at the coordinator's current base, its lists checked against the served digests: 1 when the coordinator or the
    # repository could not be reached (the next cycle tries again), 64 when a list is not the served one (the loop stops).
    sync_tree "$TREE" || return $?
    if grep -q '^open[[:space:]]*=' "$PROJECT_CONFIG" 2>/dev/null; then
        [ -n "${REDDINGTON_PROJECT_ID:-}" ] || fail "an open-list project needs REDDINGTON_PROJECT_ID (the id the coordinator registered)"
        [ -e "$DATA/target" ] || fail "an open-list project needs the target executable staged as $DATA/target"
        run_open_cycle
        return
    fi
    # Flags only: the key stays in the environment, never on the command line.
    set -- --config "$PROJECT_CONFIG" --tree "$TREE" \
        --server "$REDDINGTON_SERVER_URL" --toolchain-dir "$COMPILER_DIR"
    if [ -n "${REDDINGTON_CONTRIBUTOR_ID:-}" ]; then
        set -- "$@" --contributor "$REDDINGTON_CONTRIBUTOR_ID"
    fi
    if [ -n "${REDDINGTON_PROJECT_ID:-}" ]; then
        set -- "$@" --project-id "$REDDINGTON_PROJECT_ID"
    fi
    reddington-worker "$@"
}

# shellcheck disable=SC1091
. /usr/local/bin/loop.sh
run_loop
