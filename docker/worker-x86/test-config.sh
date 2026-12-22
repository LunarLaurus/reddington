#!/bin/sh
# Test of config.sh: where the worker container finds the project config. No docker, no network. Run:
#   sh docker/worker-x86/test-config.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/data" "$tmp/tree/.reddington"
export DATA="$tmp/data" TREE="$tmp/tree"
# shellcheck disable=SC1091
. "$here/config.sh"
fail() { echo "FAIL: $*" >&2; exit 1; }
unset REDDINGTON_CONFIG || true

# 1. Nothing anywhere: a clear error that names the volume file, the variable and the checkout.
msg=$( (resolve_config) 2>&1 ) && fail "no config was accepted"
for want in "$DATA/config.toml" REDDINGTON_CONFIG ".reddington/config.toml"; do
    case "$msg" in *"$want"*) ;; *) fail "the error does not name $want: $msg" ;; esac
done

# 2. Only the checkout has one (the old layout): it is used.
: > "$tmp/tree/.reddington/config.toml"
resolve_config >/dev/null
[ "$PROJECT_CONFIG" = "$tmp/tree/.reddington/config.toml" ] || fail "the checkout's config was not used: $PROJECT_CONFIG"

# 3. The host's own config in the volume wins over the checkout's. The filled template lives there, not in a public repository.
: > "$DATA/config.toml"
resolve_config >/dev/null
[ "$PROJECT_CONFIG" = "$DATA/config.toml" ] || fail "the volume's config did not win: $PROJECT_CONFIG"

# 4. REDDINGTON_CONFIG names another file and wins over both.
: > "$tmp/other.toml"
REDDINGTON_CONFIG="$tmp/other.toml" resolve_config >/dev/null
(REDDINGTON_CONFIG="$tmp/other.toml" resolve_config >/dev/null; [ "$PROJECT_CONFIG" = "$tmp/other.toml" ]) || fail "REDDINGTON_CONFIG was not used"

# 5. A REDDINGTON_CONFIG that does not exist is an error, never a silent fall back to the checkout.
msg=$( (REDDINGTON_CONFIG="$tmp/missing.toml" resolve_config) 2>&1 ) && fail "a missing REDDINGTON_CONFIG was accepted"
case "$msg" in *"$tmp/missing.toml"*) ;; *) fail "the error does not name the missing file: $msg" ;; esac

echo "config test: ok"
