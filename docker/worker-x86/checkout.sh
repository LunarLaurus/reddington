#!/bin/sh
# Check out the project repository at the commit the host config was registered for, and check the config's list pins against
# the checkout. Sourced by entrypoint.sh; also usable on its own for a test.
#
# The config pins the SHA-256 of the function lists and the symbol map (work.functions_sha256, work.open_sha256, work.symbols_sha256). The lists live in the project
# repository, which moves on: if the container cloned the default branch, every pin would fail after the next push. So:
#
#   checkout_tree URL TREE   fetches one commit and checks it out (detached). The commit is REDDINGTON_PROJECT_REF when set (a
#                            branch, tag or commit), else the config's project.base_commit when that is a full 40-hex commit
#                            id, else the repository's default branch. An existing tree is moved to the same commit.
#   check_pins TREE          compares the lists in TREE/.reddington with the config's pins and stops the start with a clear
#                            error naming the file, both digests and the cure when they differ.
#
# PROJECT_CONFIG is the config file (set by config.sh).

checkout_fail() {
    echo "entrypoint: error: $*" >&2
    exit 64
}

# config_value KEY FILE: the first `KEY = "value"` line of FILE, value only.
config_value() {
    sed -n "s/^$1[[:space:]]*=[[:space:]]*\"\\([^\"]*\\)\".*/\\1/p" "$2" | head -n 1
}

# The ref to check out: explicit, else the config's base_commit when it is a full commit id, else empty (default branch).
project_ref() {
    if [ -n "${REDDINGTON_PROJECT_REF:-}" ]; then
        printf '%s\n' "$REDDINGTON_PROJECT_REF"
        return 0
    fi
    base=$(config_value base_commit "${PROJECT_CONFIG:-/nonexistent}" 2>/dev/null || true)
    case "$base" in
        *[!0-9a-f]*|'') ;;
        *) [ "${#base}" -eq 40 ] && printf '%s\n' "$base" ;;
    esac
    return 0
}

checkout_tree() {
    url="$1"
    tree="$2"
    ref=$(project_ref)
    if [ ! -d "$tree/.git" ]; then
        mkdir -p "$tree"
        git -C "$tree" init -q || checkout_fail "git init of $tree failed"
        git -C "$tree" remote add origin "$url" || checkout_fail "git remote add failed"
    fi
    if git -C "$tree" fetch --depth 1 origin "${ref:-HEAD}"; then
        git -C "$tree" checkout -q --detach FETCH_HEAD ||
            git -C "$tree" reset -q --hard FETCH_HEAD ||
            checkout_fail "could not check out ${ref:-the default branch} of the project repository"
    elif [ -f "$tree/.reddington/config.toml" ] || [ -d "$tree/src" ]; then
        echo "entrypoint: warning: fetch of ${ref:-the default branch} failed, using the existing checkout" >&2
    else
        checkout_fail "git fetch of ${ref:-the default branch} from the project repository failed"
    fi
    echo "entrypoint: the project tree is at $(git -C "$tree" rev-parse HEAD 2>/dev/null || echo unknown)"
}

check_pins() {
    tree="$1"
    cfg="${PROJECT_CONFIG:-}"
    [ -f "$cfg" ] || checkout_fail "check_pins: no project config"
    for pair in "functions:functions_sha256" "open:open_sha256" "symbols:symbols_sha256"; do
        key="${pair%%:*}"
        pin_key="${pair#*:}"
        name=$(config_value "$key" "$cfg")
        pin=$(config_value "$pin_key" "$cfg")
        [ -n "$name" ] && [ -n "$pin" ] || continue
        file="$tree/.reddington/$name"
        [ -f "$file" ] || checkout_fail "the config pins .reddington/$name but the project tree has no such file"
        have=$(sha256sum "$file" | cut -d' ' -f1)
        if [ "$have" != "$pin" ]; then
            checkout_fail "pin drift: .reddington/$name in the project tree has SHA-256 $have, but the config pins $pin." \
                "The tree is at a different commit than the one the lists were pinned at. Set REDDINGTON_PROJECT_REF to that" \
                "commit, or put it in the config's project.base_commit (a full 40-character commit id), or register a new config."
        fi
    done
}
