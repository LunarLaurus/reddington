#!/bin/sh
# Test of checkout.sh: which commit of the project repository the container works on, and the pin check. Uses a local git
# repository; no network, no docker. Run:  sh docker/worker-x86/test-checkout.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

git_() { git "$@"; }
# The fixture commits with the git identity already configured; the test never sets or overrides one.
git config user.email >/dev/null 2>&1 || { echo "checkout test: skipped (no git identity is configured to commit the fixture)"; exit 0; }
sha256_of() { sha256sum "$1" | cut -d' ' -f1; }

# A project repository with two commits: the lists the host config pins, then a later change of the open list.
repo="$tmp/repo"
mkdir -p "$repo/.reddington"
git_ init -q "$repo"
printf '[[function]]\nname = "ww_a"\n' > "$repo/.reddington/functions.toml"
printf '[[function]]\nname = "ww_b"\n' > "$repo/.reddington/open.toml"
printf '[[symbol]]\nname = "_g"\naddress = "0x00401000"\n' > "$repo/.reddington/symbols.toml"
git_ -C "$repo" add . && git_ -C "$repo" commit -q -m one
c1=$(git_ -C "$repo" rev-parse HEAD)
fsha=$(sha256_of "$repo/.reddington/functions.toml")
osha=$(sha256_of "$repo/.reddington/open.toml")
ssha=$(sha256_of "$repo/.reddington/symbols.toml")
printf '[[function]]\nname = "ww_b"\n\n[[function]]\nname = "ww_c"\n' > "$repo/.reddington/open.toml"
git_ -C "$repo" add . && git_ -C "$repo" commit -q -m two
c2=$(git_ -C "$repo" rev-parse HEAD)
[ "$c1" != "$c2" ] || fail "the fixture repository has one commit"

config="$tmp/config.toml"
cat > "$config" <<TOML
[project]
base_commit = "$c1"

[work]
functions = "functions.toml"
functions_sha256 = "$fsha"
open = "open.toml"
open_sha256 = "$osha"
symbols = "symbols.toml"
symbols_sha256 = "$ssha"
TOML

# shellcheck disable=SC1091
. "$here/checkout.sh"
export PROJECT_CONFIG="$config"
URL="file://$repo"
unset REDDINGTON_PROJECT_REF || true
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=protocol.file.allow GIT_CONFIG_VALUE_0=always

# 1. No ref named: the commit the config registered (base_commit) is checked out, not the repository's newer default branch.
tree="$tmp/tree1"
checkout_tree "$URL" "$tree" >/dev/null 2>&1 || fail "the checkout failed"
[ "$(git -C "$tree" rev-parse HEAD)" = "$c1" ] || fail "the tree is at $(git -C "$tree" rev-parse HEAD), want the config's base_commit $c1"
check_pins "$tree" >/dev/null 2>&1 || fail "the pins failed at the pinned commit"

# 2. An existing tree is moved to the same commit again, even after it was moved away.
git_ -C "$tree" fetch -q --depth 1 origin "$c2" && git_ -C "$tree" checkout -q FETCH_HEAD
checkout_tree "$URL" "$tree" >/dev/null 2>&1 || fail "the second checkout failed"
[ "$(git -C "$tree" rev-parse HEAD)" = "$c1" ] || fail "a moved tree was not put back at $c1"

# 3. REDDINGTON_PROJECT_REF wins over base_commit.
tree3="$tmp/tree3"
REDDINGTON_PROJECT_REF="$c2" checkout_tree "$URL" "$tree3" >/dev/null 2>&1 || fail "the checkout at an explicit ref failed"
[ "$(git -C "$tree3" rev-parse HEAD)" = "$c2" ] || fail "REDDINGTON_PROJECT_REF was not used"

# 4. Pin drift: at the newer commit the open list no longer matches its pin. The error names the file, both digests and the cure.
msg=$( (check_pins "$tree3") 2>&1 ) && fail "a drifted open list passed the pin check"
for want in ".reddington/open.toml" "$osha" "$(sha256_of "$tree3/.reddington/open.toml")" REDDINGTON_PROJECT_REF base_commit; do
    case "$msg" in *"$want"*) ;; *) fail "the pin error does not mention '$want': $msg" ;; esac
done

# 5. With no usable base_commit (a placeholder) and no ref, the default branch is used and the pin check then catches the drift.
sed 's/^base_commit = .*/base_commit = "<BASE_COMMIT>"/' "$config" > "$tmp/config-placeholder.toml"
tree5="$tmp/tree5"
PROJECT_CONFIG="$tmp/config-placeholder.toml" checkout_tree "$URL" "$tree5" >/dev/null 2>&1 || fail "the default-branch checkout failed"
[ "$(git -C "$tree5" rev-parse HEAD)" = "$c2" ] || fail "the default branch was not used without a base_commit"
msg=$( (PROJECT_CONFIG="$tmp/config-placeholder.toml" check_pins "$tree5") 2>&1 ) && fail "drift went unnoticed on the default branch"

# 6. A config that pins nothing has nothing to check.
printf '[project]\nid = "x"\n' > "$tmp/config-nopin.toml"
PROJECT_CONFIG="$tmp/config-nopin.toml" check_pins "$tree5" >/dev/null 2>&1 || fail "a config without pins failed the pin check"

# 7. A pinned list that is missing from the tree is an error that names it.
rm "$tree/.reddington/functions.toml"
msg=$( (check_pins "$tree") 2>&1 ) && fail "a missing list passed the pin check"
case "$msg" in *functions.toml*) ;; *) fail "the missing list is not named: $msg" ;; esac

# 8. A symbol map is checked like the lists: a changed file is pin drift naming the file and both digests, a missing one is named.
tree8="$tmp/tree8"
checkout_tree "$URL" "$tree8" >/dev/null 2>&1 || fail "the checkout for the symbol map test failed"
check_pins "$tree8" >/dev/null 2>&1 || fail "the pins failed with a matching symbol map"
printf '[[symbol]]\nname = "_g"\naddress = "0x00402000"\n' > "$tree8/.reddington/symbols.toml"
msg=$( (check_pins "$tree8") 2>&1 ) && fail "a drifted symbol map passed the pin check"
for want in ".reddington/symbols.toml" "$ssha" "$(sha256_of "$tree8/.reddington/symbols.toml")"; do
    case "$msg" in *"$want"*) ;; *) fail "the symbol map pin error does not mention '$want': $msg" ;; esac
done
rm "$tree8/.reddington/symbols.toml"
msg=$( (check_pins "$tree8") 2>&1 ) && fail "a missing symbol map passed the pin check"
case "$msg" in *symbols.toml*) ;; *) fail "the missing symbol map is not named: $msg" ;; esac

echo "checkout test: ok"
