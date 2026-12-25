#!/bin/sh
# Test of checkout.sh: the container works on the commit the coordinator serves, and checks its lists against the digests served
# with it. The coordinator is a stub worker program that prints run data (the real one verifies the signed manifest first; its
# Go tests cover that). Uses a local git repository; no network, no docker. Run:  sh docker/worker-x86/test-checkout.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

git_() { git "$@"; }
# The fixture commits with the git identity already configured; the test never sets or overrides one.
git config user.email >/dev/null 2>&1 || { echo "checkout test: skipped (no git identity is configured to commit the fixture)"; exit 0; }
sha256_of() { sha256sum "$1" | cut -d' ' -f1; }

# A project repository with two commits: the lists at the first base, then a landing that changes the open list.
repo="$tmp/repo"
mkdir -p "$repo/.reddington"
git_ init -q "$repo"
printf '[[function]]\nname = "ww_a"\n' > "$repo/.reddington/functions.toml"
printf '[[function]]\nname = "ww_b"\n' > "$repo/.reddington/open.toml"
printf '[[symbol]]\nname = "_g"\naddress = "0x00401000"\n' > "$repo/.reddington/symbols.toml"
git_ -C "$repo" add . && git_ -C "$repo" commit -q -m one
c1=$(git_ -C "$repo" rev-parse HEAD)
fsha=$(sha256_of "$repo/.reddington/functions.toml")
osha1=$(sha256_of "$repo/.reddington/open.toml")
ssha=$(sha256_of "$repo/.reddington/symbols.toml")
printf '[[function]]\nname = "ww_b"\n\n[[function]]\nname = "ww_c"\n' > "$repo/.reddington/open.toml"
git_ -C "$repo" add . && git_ -C "$repo" commit -q -m two
c2=$(git_ -C "$repo" rev-parse HEAD)
osha2=$(sha256_of "$repo/.reddington/open.toml")
[ "$c1" != "$c2" ] || fail "the fixture repository has one commit"

# The host config names the lists and pins none of them.
config="$tmp/config.toml"
printf '[work]\nfunctions = "functions.toml"\nopen = "open.toml"\nsymbols = "symbols.toml"\n' > "$config"

# The stub worker: "manifest" prints the run data in $tmp/run-data, or fails when the file is missing (an unreachable coordinator).
stub="$tmp/reddington-worker"
cat > "$stub" <<STUB
#!/bin/sh
printf '%s\n' "\$*" >> "$tmp/worker-calls"
[ "\$1" = manifest ] || exit 2
[ -f "$tmp/run-data" ] || { echo "manifest: fetch manifest: status 502" >&2; exit 1; }
cat "$tmp/run-data"
STUB
chmod +x "$stub"
serve() { printf 'base_commit %s\nfunctions_sha256 %s\nopen_sha256 %s\nsymbols_sha256 %s\n' "$1" "$fsha" "$2" "$ssha" > "$tmp/run-data"; }

# shellcheck disable=SC1091
. "$here/checkout.sh"
export PROJECT_CONFIG="$config" WORKER_BIN="$stub" REDDINGTON_SERVER_URL=https://coordinator.example.org REDDINGTON_PROJECT_ID=ww
URL="file://$repo"
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=protocol.file.allow GIT_CONFIG_VALUE_0=always

# 1. The first clone is the default branch; the first sync moves it to the served base, not the newer default branch.
tree="$tmp/tree"
checkout_tree "$URL" "$tree" >/dev/null 2>&1 || fail "the clone failed"
[ "$(git -C "$tree" rev-parse HEAD)" = "$c2" ] || fail "the first clone is not the default branch"
serve "$c1" "$osha1"
sync_tree "$tree" >/dev/null 2>&1 || fail "the sync to the served base failed"
[ "$(git -C "$tree" rev-parse HEAD)" = "$c1" ] || fail "the tree is at $(git -C "$tree" rev-parse HEAD), want the served base $c1"
grep -q -- "manifest --config $config --server https://coordinator.example.org --project-id ww" "$tmp/worker-calls" ||
    fail "the worker was not asked for the manifest of the project: $(cat "$tmp/worker-calls")"

# 2. A landing moves the base: the next sync follows it, with no restart.
serve "$c2" "$osha2"
sync_tree "$tree" >/dev/null 2>&1 || fail "the sync after a landing failed"
[ "$(git -C "$tree" rev-parse HEAD)" = "$c2" ] || fail "the tree did not follow the base to $c2"

# 3. A list that is not the served one is refused with 64, naming the file, both digests and the base.
serve "$c2" "$osha1"
status=0
msg=$(sync_tree "$tree" 2>&1) || status=$?
[ "$status" -eq 64 ] || fail "a list that is not the served one ended with status $status, want 64: $msg"
for want in ".reddington/open.toml" "$osha1" "$osha2" "$c2"; do
    case "$msg" in *"$want"*) ;; *) fail "the refusal does not mention '$want': $msg" ;; esac
done

# 4. A coordinator that cannot be reached is status 1 (the next cycle tries again), and the tree stays where it is.
rm "$tmp/run-data"
status=0
sync_tree "$tree" >/dev/null 2>&1 || status=$?
[ "$status" -eq 1 ] || fail "an unreachable coordinator ended with status $status, want 1"
[ "$(git -C "$tree" rev-parse HEAD)" = "$c2" ] || fail "the tree moved without run data"

# 5. A list the config names but the coordinator serves no digest for is refused: nothing stands in for the served digest.
printf 'base_commit %s\nfunctions_sha256 %s\nopen_sha256 %s\n' "$c2" "$fsha" "$osha2" > "$tmp/run-data"
status=0
msg=$(sync_tree "$tree" 2>&1) || status=$?
[ "$status" -eq 64 ] || fail "a named list with no served digest ended with status $status, want 64"
case "$msg" in *"serves no SHA-256"*symbols.toml*|*symbols.toml*"serves no SHA-256"*) ;; *) fail "the missing digest is not named: $msg" ;; esac

# 6. A named list that is missing from the tree at the base is an error that names it.
serve "$c2" "$osha2"
rm "$tree/.reddington/symbols.toml"
status=0
msg=$(check_lists "$tree" "$(cat "$tmp/run-data")" 2>&1) || status=$?
[ "$status" -eq 64 ] || fail "a missing list ended with status $status, want 64"
case "$msg" in *symbols.toml*) ;; *) fail "the missing list is not named: $msg" ;; esac
git -C "$tree" checkout -q -- .reddington/symbols.toml

# 7. A config that is the checkout's own is read again at the base: the worker is asked twice when the tree moves.
cp "$config" "$tree/.reddington/config.toml"
serve "$c1" "$osha1"
: > "$tmp/worker-calls"
PROJECT_CONFIG="$tree/.reddington/config.toml" sync_tree "$tree" >/dev/null 2>&1 || fail "the sync with the checkout's config failed"
[ "$(grep -c '^manifest ' "$tmp/worker-calls")" -eq 2 ] || fail "the worker was not asked again after the move: $(cat "$tmp/worker-calls")"

echo "checkout test: ok"
