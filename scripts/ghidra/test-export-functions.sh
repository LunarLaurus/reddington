#!/bin/sh
# Test of export-functions.sh with a stub analyzeHeadless. Run:  sh scripts/ghidra/test-export-functions.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

mkdir -p "$tmp/ghidra/support"
# The stub records its heap and arguments, then writes three records (one entry twice) to the file after the script name.
cat > "$tmp/ghidra/support/analyzeHeadless" <<'STUB'
#!/bin/sh
echo "MAXMEM=$MAXMEM $*" > "$STUB_LOG"
[ -n "${STUB_FAIL:-}" ] && { echo "analysis broke"; exit 1; }
while [ $# -gt 0 ]; do
    if [ "$1" = "-postScript" ]; then out=$3; break; fi
    shift
done
if [ -n "${STUB_RECORDS:-}" ]; then printf '%s\n' "$STUB_RECORDS" > "$out"; exit 0; fi
printf '%s\n' '{"entry":"0x00401020","size":16}' '{"entry":"0x00401000","size":32}' '{"entry":"0x00401020","size":16}' > "$out"
STUB
chmod +x "$tmp/ghidra/support/analyzeHeadless"
: > "$tmp/target.exe"

export GHIDRA_HOME="$tmp/ghidra" STUB_LOG="$tmp/args"
out=$(sh "$here/export-functions.sh" -m 900M "$tmp/target.exe" "$tmp/fns") || fail "a good run failed: $out"
case "$out" in *"2 functions"*) ;; *) fail "unexpected report: $out" ;; esac
[ "$(grep '^0x' "$tmp/fns.txt" | tr '\n' ' ')" = "0x00401000 0x00401020 " ] || fail "the entry list is not sorted and unique"
head -1 "$tmp/fns.txt" | grep -q '^# Function starts of target.exe' || fail "the entry list has no header"
grep -q 'MAXMEM=900M ' "$tmp/args" || fail "the heap was not passed"
grep -q -- '-deleteProject' "$tmp/args" || fail "the Ghidra project is kept"

# A 16-bit program's segment:offset entries are listed too.
STUB_RECORDS='{"entry":"0x1000:0034","size":8}
{"entry":"0x1000:0000","size":52}' sh "$here/export-functions.sh" "$tmp/target.exe" "$tmp/ne" > /dev/null ||
    fail "a 16-bit run failed"
[ "$(grep '^0x' "$tmp/ne.txt" | tr '\n' ' ')" = "0x1000:0000 0x1000:0034 " ] || fail "segment:offset entries were not listed"

# An analyser failure is reported with its log, and exits 1.
err=$(STUB_FAIL=1 sh "$here/export-functions.sh" "$tmp/target.exe" "$tmp/bad" 2>&1) && fail "a failed analysis passed"
case "$err" in *"analysis broke"*) ;; *) fail "the analyser's log was not shown: $err" ;; esac

# A missing exe is refused before the analyser runs.
sh "$here/export-functions.sh" "$tmp/none.exe" "$tmp/x" 2>/dev/null && fail "a missing exe was accepted"
echo "OK test-export-functions"
