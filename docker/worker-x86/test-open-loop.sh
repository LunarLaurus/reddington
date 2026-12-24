#!/bin/sh
# Test of open-loop.sh with stub programs. No docker, no network, no compiler. Run:  sh docker/worker-x86/test-open-loop.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/tree/.reddington" "$tmp/tree/src" "$tmp/data" "$tmp/bin"
for f in a b c d; do echo "void f() {}" > "$tmp/tree/src/$f.cpp"; done
cat > "$tmp/tree/.reddington/open.toml" <<'TOML'
[[function]]
name = "ww_a"
source = "src/a.cpp"
address = "0x00401000"
gap = 8

[[function]]
name = "ww_nosrc"
source = "src/missing.cpp"
address = "0x00401800"
gap = 8

[[function]]
name = "ww_escape"
source = "../outside.cpp"
address = "0x00401900"
gap = 8

[[function]]
name = "ww_closed"
source = "src/b.cpp"
address = "0x00402000"
gap = 8

[[function]]
name = "ww_c"
source = "src/c.cpp"
address = "0x00403000"
gap = 8

[[function]]
name = "ww_d"
source = "src/d.cpp"
address = "0x00404000"
gap = 8
TOML

# curl stub: /bands answers 200 unless NO_WORK is set; /packet answers 404 for ww_closed.
cat > "$tmp/bin/curl" <<'STUB'
#!/bin/sh
url=""
for a in "$@"; do url="$a"; done
case "$url" in
    */bands\?*) [ -z "${NO_WORK:-}" ] || exit 22 ;;
    */packet\?*ww_closed*) exit 22 ;;
esac
exit 0
STUB
# worker stub: records the function it was asked for and the whole command line.
cat > "$tmp/bin/worker" <<STUB
#!/bin/sh
echo "\$@" >> "$tmp/calls"
STUB
chmod +x "$tmp/bin/curl" "$tmp/bin/worker"

export TREE="$tmp/tree" DATA="$tmp/data" REDDINGTON_SERVER_URL=https://c.example REDDINGTON_PROJECT_ID=reg-id
export REDDINGTON_CONTRIBUTOR_ID=ada CURL_BIN="$tmp/bin/curl" WORKER_BIN="$tmp/bin/worker"
# shellcheck disable=SC1091
. "$here/open-loop.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }

# Cycle 1 with a batch of 2: the first two offered functions, in list order, skipping the closed one.
REDDINGTON_FUNCTION_BATCH=2 run_open_cycle >/dev/null
[ "$(wc -l < "$tmp/calls")" -eq 2 ] || fail "expected 2 worker runs, got $(wc -l < "$tmp/calls")"
grep -q -- '--function ww_a ' "$tmp/calls" || fail "ww_a was not worked"
grep -q -- '--function ww_c ' "$tmp/calls" || fail "ww_c was not worked"
grep -q 'ww_closed' "$tmp/calls" && fail "a closed function was worked"
grep -q 'ww_nosrc' "$tmp/calls" && fail "a function with no source file in the checkout was worked"
grep -q 'ww_escape' "$tmp/calls" && fail "a function whose source path leaves the checkout was worked"
echo "x" > "$tmp/outside.cpp"
grep -q -- '--open' "$tmp/calls" || fail "--open was not passed"
grep -q -- "--functions $tmp/tree/.reddington/open.toml" "$tmp/calls" || fail "the open list was not passed"
grep -q -- "--target $tmp/data/target" "$tmp/calls" || fail "the target was not passed"
grep -q -- '--generator flags' "$tmp/calls" || fail "the default generator was not passed"
grep -q -- '--project-id reg-id' "$tmp/calls" || fail "the registered project id was not passed"
grep -q -- "--config $tmp/tree/.reddington/config.toml " "$tmp/calls" || fail "the checkout's config was not the default"

# A config resolved by the entrypoint (the host's own, in the volume) is the one the worker gets.
cp "$tmp/data/open-cursor" "$tmp/cursor.saved"
: > "$tmp/calls"
PROJECT_CONFIG="$tmp/data/config.toml" REDDINGTON_FUNCTION_BATCH=1 run_open_cycle >/dev/null
grep -q -- "--config $tmp/data/config.toml " "$tmp/calls" || fail "PROJECT_CONFIG was not passed to the worker: $(cat "$tmp/calls")"
cp "$tmp/cursor.saved" "$tmp/data/open-cursor"
grep -qi 'key' "$tmp/calls" && fail "something key-like is on the worker command line"

# Cycle 2 resumes after the last function worked on: ww_d, then wraps to ww_a.
: > "$tmp/calls"
REDDINGTON_FUNCTION_BATCH=2 run_open_cycle >/dev/null
grep -q -- '--function ww_d ' "$tmp/calls" || fail "the second cycle did not resume at ww_d"
grep -q -- '--function ww_a ' "$tmp/calls" || fail "the second cycle did not wrap to ww_a"

# A keyed project has no contributor name: the worker is then run without --contributor (the server assigns the id).
: > "$tmp/calls"
saved_contributor=$REDDINGTON_CONTRIBUTOR_ID
unset REDDINGTON_CONTRIBUTOR_ID
REDDINGTON_FUNCTION_BATCH=1 run_open_cycle >/dev/null
[ "$(wc -l < "$tmp/calls")" -eq 1 ] || fail "the worker was not run without a contributor name"
grep -q -- '--contributor' "$tmp/calls" && fail "--contributor was passed although REDDINGTON_CONTRIBUTOR_ID is unset"
export REDDINGTON_CONTRIBUTOR_ID=$saved_contributor

# No open work: nothing is run.
: > "$tmp/calls"
NO_WORK=1 run_open_cycle >/dev/null
[ ! -s "$tmp/calls" ] || fail "the worker ran with no open work"

# A config that names a symbol map: the worker gets it from the checkout; a named map that is missing stops the cycle with 64.
printf '[work]\nsymbols = "symbols.toml"\nsymbols_sha256 = "%s"\n' "$(printf 'x' | sha256sum | cut -d' ' -f1)" > "$tmp/cfg-symbols.toml"
printf '[[symbol]]\nname = "_g"\naddress = "0x00401000"\n' > "$tmp/tree/.reddington/symbols.toml"
: > "$tmp/calls"
PROJECT_CONFIG="$tmp/cfg-symbols.toml" REDDINGTON_FUNCTION_BATCH=1 run_open_cycle >/dev/null
grep -q -- "--symbols $tmp/tree/.reddington/symbols.toml" "$tmp/calls" || fail "the symbol map was not passed: $(cat "$tmp/calls")"
: > "$tmp/calls"
REDDINGTON_FUNCTION_BATCH=1 run_open_cycle >/dev/null
grep -q -- '--symbols' "$tmp/calls" && fail "--symbols was passed although the config names no symbol map"
rm "$tmp/tree/.reddington/symbols.toml"
: > "$tmp/calls"
status=0
PROJECT_CONFIG="$tmp/cfg-symbols.toml" REDDINGTON_FUNCTION_BATCH=1 run_open_cycle >/dev/null 2>"$tmp/err" || status=$?
[ "$status" -eq 64 ] || fail "a missing symbol map ended with status $status, want 64"
grep -q 'symbols.toml' "$tmp/err" || fail "the missing symbol map is not named: $(cat "$tmp/err")"
[ ! -s "$tmp/calls" ] || fail "the worker ran without the pinned symbol map"

# The seeds generator writes the whole source file, so it works on an open function whose source does not exist yet; a path
# that leaves the checkout is still refused, and flags (which edits an existing file) still skips such a function.
cp "$tmp/data/open-cursor" "$tmp/cursor.saved"
: > "$tmp/calls"
REDDINGTON_GENERATOR=seeds REDDINGTON_FUNCTION_BATCH=10 run_open_cycle >/dev/null ||
    fail "the seeds generator was refused"
grep -q -- '--generator seeds' "$tmp/calls" || fail "seeds was not passed to the worker"
grep -q 'ww_nosrc' "$tmp/calls" || fail "seeds was not run on a function with no source file yet"
grep -q 'ww_escape' "$tmp/calls" && fail "seeds was run on a source path that leaves the checkout"
cp "$tmp/cursor.saved" "$tmp/data/open-cursor"

# A config that names its open list (work.open) is worked from that file, so one repository can hold the open lists of two
# programs (a 32-bit launcher's open.toml and a 16-bit game's own). A named list that is missing stops the cycle with 2.
printf '[work]\nopen = "open_win16.toml"\nopen_sha256 = "%s"\n' "$(printf 'x' | sha256sum | cut -d' ' -f1)" > "$tmp/cfg-open.toml"
cat > "$tmp/tree/.reddington/open_win16.toml" <<'TOML'
[[function]]
name = "Done"
source = "src/win16/Done.c"
address = "1:0010"
gap = 16
symbol = "_Done"
TOML
mkdir -p "$tmp/tree/src/win16"
echo "int Done(void);" > "$tmp/tree/src/win16/Done.c"
: > "$tmp/calls"
PROJECT_CONFIG="$tmp/cfg-open.toml" REDDINGTON_FUNCTION_BATCH=1 run_open_cycle >/dev/null
grep -q -- "--function Done " "$tmp/calls" || fail "the named open list was not worked: $(cat "$tmp/calls")"
grep -q -- "--functions $tmp/tree/.reddington/open_win16.toml" "$tmp/calls" || fail "the named open list was not passed: $(cat "$tmp/calls")"
: > "$tmp/calls"
PROJECT_CONFIG="$tmp/cfg-open.toml" REDDINGTON_GENERATOR=seeds REDDINGTON_FUNCTION_BATCH=1 run_open_cycle >/dev/null
grep -q -- "--function Done " "$tmp/calls" || fail "the named open list was not worked by seeds: $(cat "$tmp/calls")"
grep -q -- '--generator seeds' "$tmp/calls" || fail "seeds was not passed with the named open list"
grep -q -- "--functions $tmp/tree/.reddington/open_win16.toml" "$tmp/calls" || fail "the named list was not passed to seeds"
rm "$tmp/tree/.reddington/open_win16.toml"
: > "$tmp/calls"
status=0
PROJECT_CONFIG="$tmp/cfg-open.toml" REDDINGTON_FUNCTION_BATCH=1 run_open_cycle >/dev/null 2>"$tmp/err" || status=$?
[ "$status" -eq 2 ] || fail "a missing named open list ended with status $status, want 2"
grep -q 'open_win16.toml' "$tmp/err" || fail "the missing open list is not named: $(cat "$tmp/err")"
[ ! -s "$tmp/calls" ] || fail "the worker ran without the named open list"

# The order the list is walked in. The open list is largest gap first; the seeds generator starts with the smallest, where its
# readers take the functions, and flags keeps the list order. REDDINGTON_OPEN_ORDER (largest or smallest) overrides either.
# Equal gaps go by name, so the walk is the same every time; each order keeps its own cursor.
mkdir -p "$tmp/tree2/.reddington" "$tmp/tree2/src" "$tmp/data2"
for f in a m b c; do echo "void f() {}" > "$tmp/tree2/src/$f.cpp"; done
printf '[[function]]\nname = "ww_a"\nsource = "src/a.cpp"\naddress = "0x00401000"\ngap = 100\n\n' > "$tmp/tree2/.reddington/open.toml"
printf '[[function]]\nname = "ww_m"\nsource = "src/m.cpp"\naddress = "0x00402000"\ngap = 50\n\n' >> "$tmp/tree2/.reddington/open.toml"
printf '[[function]]\nname = "ww_b"\nsource = "src/b.cpp"\naddress = "0x00403000"\ngap = 10\n\n' >> "$tmp/tree2/.reddington/open.toml"
printf '[[function]]\nname = "ww_c"\nsource = "src/c.cpp"\naddress = "0x00404000"\ngap = 10\n' >> "$tmp/tree2/.reddington/open.toml"
worked_names() { sed -n 's/.*--function \([A-Za-z0-9_]*\) .*/\1/p' "$tmp/calls" | tr '\n' ' '; }
(
    export TREE="$tmp/tree2" DATA="$tmp/data2"
    : > "$tmp/calls"
    REDDINGTON_GENERATOR=seeds REDDINGTON_FUNCTION_BATCH=2 run_open_cycle >/dev/null
    [ "$(worked_names)" = "ww_b ww_c " ] || fail "seeds did not start with the smallest gaps, ties by name: $(worked_names)"
    : > "$tmp/calls"
    REDDINGTON_GENERATOR=seeds REDDINGTON_FUNCTION_BATCH=2 run_open_cycle >/dev/null
    [ "$(worked_names)" = "ww_m ww_a " ] || fail "the smallest-first cursor did not resume: $(worked_names)"
    : > "$tmp/calls"
    REDDINGTON_GENERATOR=seeds REDDINGTON_FUNCTION_BATCH=1 run_open_cycle >/dev/null
    [ "$(worked_names)" = "ww_b " ] || fail "the smallest-first walk did not wrap: $(worked_names)"
    [ ! -f "$tmp/data2/open-cursor" ] || fail "the smallest-first walk wrote the list-order cursor"

    : > "$tmp/calls"
    REDDINGTON_GENERATOR=seeds REDDINGTON_OPEN_ORDER=largest REDDINGTON_FUNCTION_BATCH=2 run_open_cycle >/dev/null
    [ "$(worked_names)" = "ww_a ww_m " ] || fail "REDDINGTON_OPEN_ORDER=largest did not give the list order: $(worked_names)"
    : > "$tmp/calls"
    REDDINGTON_GENERATOR=seeds REDDINGTON_OPEN_ORDER=largest REDDINGTON_FUNCTION_BATCH=2 run_open_cycle >/dev/null
    [ "$(worked_names)" = "ww_b ww_c " ] || fail "the list-order cursor did not resume: $(worked_names)"

    rm -f "$tmp/data2/open-cursor" "$tmp/data2/open-cursor-smallest"
    : > "$tmp/calls"
    REDDINGTON_FUNCTION_BATCH=2 run_open_cycle >/dev/null
    [ "$(worked_names)" = "ww_a ww_m " ] || fail "flags did not keep the list order by default: $(worked_names)"
    : > "$tmp/calls"
    REDDINGTON_OPEN_ORDER=smallest REDDINGTON_FUNCTION_BATCH=2 run_open_cycle >/dev/null
    [ "$(worked_names)" = "ww_b ww_c " ] || fail "REDDINGTON_OPEN_ORDER=smallest did not apply to flags: $(worked_names)"
    REDDINGTON_OPEN_ORDER=biggest run_open_cycle >/dev/null 2>&1 && fail "a bad REDDINGTON_OPEN_ORDER was accepted"
    true
) || exit 1

# An entry marked lease = "with-parent" is matched with its parent function and is never leased alone, in either order; it stays
# in the list, and the cursor counts only what can be leased.
mkdir -p "$tmp/tree3/.reddington" "$tmp/tree3/src" "$tmp/data3"
for f in a p b; do echo "void f() {}" > "$tmp/tree3/src/$f.cpp"; done
printf '[[function]]\nname = "ww_a"\nsource = "src/a.cpp"\naddress = "0x00401000"\ngap = 30\n\n' > "$tmp/tree3/.reddington/open.toml"
printf '[[function]]\nname = "ww_p"\nsource = "src/p.cpp"\naddress = "0x00402000"\ngap = 20\nsymbol = "fn_00402000"\nlease = "with-parent"\nparent = "ww_a"\n\n' >> "$tmp/tree3/.reddington/open.toml"
printf '[[function]]\nname = "ww_b"\nsource = "src/b.cpp"\naddress = "0x00403000"\ngap = 10\n' >> "$tmp/tree3/.reddington/open.toml"
(
    export TREE="$tmp/tree3" DATA="$tmp/data3"
    : > "$tmp/calls"
    REDDINGTON_FUNCTION_BATCH=5 run_open_cycle >/dev/null
    [ "$(worked_names)" = "ww_a ww_b " ] || fail "the list order leased a function that belongs to its parent: $(worked_names)"
    : > "$tmp/calls"
    REDDINGTON_GENERATOR=seeds REDDINGTON_FUNCTION_BATCH=5 run_open_cycle >/dev/null
    [ "$(worked_names)" = "ww_b ww_a " ] || fail "smallest first leased a function that belongs to its parent: $(worked_names)"
    [ "$(wc -l < "$tmp/calls")" -eq 2 ] || fail "more workers than leasable functions"
) || exit 1

# Bad settings are refused.
REDDINGTON_FUNCTION_BATCH=abc run_open_cycle >/dev/null 2>&1 && fail "a bad batch was accepted"
REDDINGTON_GENERATOR=author run_open_cycle >/dev/null 2>&1 && fail "the author generator was accepted"
REDDINGTON_GENERATOR=permute run_open_cycle >/dev/null 2>&1 && fail "the permute generator was accepted for a func-bytes project"
REDDINGTON_GENERATOR=solve:regs run_open_cycle >/dev/null 2>&1 && fail "a solve generator was accepted for a func-bytes project"
echo "open-loop test: ok"
