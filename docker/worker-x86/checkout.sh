#!/bin/sh
# Check out the project repository at the base commit the coordinator serves, and check the lists in the checkout against the
# SHA-256 digests served with it. Sourced by entrypoint.sh; also usable on its own for a test.
#
# The base and the digests come from the coordinator's signed manifest: `reddington-worker manifest` fetches it and verifies its
# signature (with the config's [server] public_key when the config declares one) before it prints anything. The shell never reads
# a commit or a digest from the config. A landing moves the base, so entrypoint.sh syncs the tree before every cycle:
#
#   checkout_tree URL TREE   makes TREE a clone of URL the first time, at the default branch, so a project whose config is the
#                            checkout's own has a config to ask the coordinator with. An existing tree is left as it is.
#   sync_tree TREE           asks the coordinator for the run data, moves TREE to the served base (fetching that one commit
#                            when TREE is not at it), asks again when the config is the checkout's own (it is read at the base
#                            then), and checks every list (check_lists). It returns 0, 1 when the coordinator or the repository
#                            could not be reached (the next cycle tries again), and 64 when a list is missing or is not the
#                            served one (the loop stops: waiting would only repeat it).
#
# PROJECT_CONFIG is the config file (set by config.sh); REDDINGTON_SERVER_URL and REDDINGTON_PROJECT_ID are passed on to the
# worker, and REDDINGTON_ALLOW_HTTP is read by it from the environment. WORKER_BIN is the worker program (default
# reddington-worker); a test points it at a stub.

checkout_fail() {
    echo "entrypoint: error: $*" >&2
    exit 64
}

# config_value KEY FILE: the first `KEY = "value"` line of FILE, value only.
config_value() {
    sed -n "s/^$1[[:space:]]*=[[:space:]]*\"\\([^\"]*\\)\".*/\\1/p" "$2" | head -n 1
}

# run_data_value KEY DATA: the value of the line "KEY value" of the run data.
run_data_value() {
    printf '%s\n' "$2" | sed -n "s/^$1 //p" | head -n 1
}

# run_data: the coordinator's run data for the project, verified by the worker: "base_commit <commit>", then
# "<list>_sha256 <digest>" for every list it serves a digest for.
run_data() {
    set -- manifest --config "$PROJECT_CONFIG"
    [ -z "${REDDINGTON_SERVER_URL:-}" ] || set -- "$@" --server "$REDDINGTON_SERVER_URL"
    [ -z "${REDDINGTON_PROJECT_ID:-}" ] || set -- "$@" --project-id "$REDDINGTON_PROJECT_ID"
    "${WORKER_BIN:-reddington-worker}" "$@"
}

checkout_tree() {
    url="$1"
    tree="$2"
    [ ! -d "$tree/.git" ] || return 0
    mkdir -p "$tree"
    git -C "$tree" init -q || checkout_fail "git init of $tree failed"
    git -C "$tree" remote add origin "$url" || checkout_fail "git remote add failed"
    git -C "$tree" fetch -q --depth 1 origin HEAD || checkout_fail "git fetch of the default branch from the project repository failed"
    git -C "$tree" checkout -q --detach FETCH_HEAD || checkout_fail "could not check out the default branch of the project repository"
}

sync_tree() {
    tree="$1"
    [ -f "${PROJECT_CONFIG:-}" ] || { echo "entrypoint: error: sync_tree: no project config" >&2; return 64; }
    if ! data=$(run_data); then
        echo "entrypoint: the coordinator's manifest could not be read or verified; the tree was not moved" >&2
        return 1
    fi
    base=$(run_data_value base_commit "$data")
    [ -n "$base" ] || { echo "entrypoint: the coordinator served no base commit" >&2; return 1; }
    if [ "$(git -C "$tree" rev-parse HEAD 2>/dev/null)" != "$base" ]; then
        if ! git -C "$tree" fetch -q --depth 1 origin "$base"; then
            echo "entrypoint: git fetch of the base $base from the project repository failed" >&2
            return 1
        fi
        if ! git -C "$tree" checkout -q --detach FETCH_HEAD && ! git -C "$tree" reset -q --hard FETCH_HEAD; then
            echo "entrypoint: error: could not check out the base $base of the project repository" >&2
            return 64
        fi
        echo "entrypoint: the project tree is at the coordinator's base $base"
        case "$PROJECT_CONFIG" in
            "$tree"/*)
                # The config is the checkout's own: ask again with the config as it is at the base.
                if ! data=$(run_data); then
                    echo "entrypoint: the coordinator's manifest could not be read with the config at the base $base" >&2
                    return 1
                fi
                if [ "$(run_data_value base_commit "$data")" != "$base" ]; then
                    echo "entrypoint: the coordinator's base moved while the tree was checked out; trying again next cycle" >&2
                    return 1
                fi ;;
        esac
    fi
    check_lists "$tree" "$data"
}

# check_lists TREE DATA: every list the config names must be in TREE/.reddington and have the digest the coordinator serves for
# it at the base. A list either side knows of and the other does not is an error too. Nothing falls back to a digest of its own.
check_lists() {
    tree="$1"
    data="$2"
    base=$(run_data_value base_commit "$data")
    for key in functions open symbols; do
        name=$(config_value "$key" "$PROJECT_CONFIG")
        want=$(run_data_value "${key}_sha256" "$data")
        [ -n "$name" ] || [ -n "$want" ] || continue
        if [ -z "$name" ]; then
            echo "entrypoint: error: the coordinator serves a SHA-256 for work.$key, but the config names no such list" >&2
            return 64
        fi
        if [ -z "$want" ]; then
            echo "entrypoint: error: the config names .reddington/$name (work.$key), but the coordinator serves no SHA-256 for" \
                "it at base $base: the coordinator must be given the project's config" >&2
            return 64
        fi
        file="$tree/.reddington/$name"
        if [ ! -f "$file" ]; then
            echo "entrypoint: error: the config names .reddington/$name but the project tree at base $base has no such file" >&2
            return 64
        fi
        have=$(sha256sum "$file" | cut -d' ' -f1)
        if [ "$have" != "$want" ]; then
            echo "entrypoint: error: .reddington/$name in the project tree has SHA-256 $have, but the coordinator serves $want" \
                "for it at base $base. The tree is not the commit the coordinator works from; the list is refused." >&2
            return 64
        fi
    done
    return 0
}
