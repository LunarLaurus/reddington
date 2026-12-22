#!/bin/sh
# Test of idle-check.sh with stub /proc/stat files. Run:  sh scripts/worker-x86/test-idle-check.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

# A stub sleep: instead of waiting, it replaces the stat file with the "later" sample.
cat > "$tmp/sleep" <<STUB
#!/bin/sh
cp "$tmp/after" "$tmp/stat"
STUB
chmod +x "$tmp/sleep"

# cpu user nice system idle iowait irq softirq steal guest guest_nice
printf 'cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 1 0 1 8 0 0 0 0 0 0\n' > "$tmp/before"

check() {
    cp "$tmp/before" "$tmp/stat"
    IDLE_CHECK_STAT="$tmp/stat" IDLE_CHECK_SLEEP="$tmp/sleep" sh "$here/idle-check.sh" "$@"
}

# 900 of 1000 ticks in the window were idle (90 percent): idle enough at the default threshold of 70.
printf 'cpu  110 0 110 1580 0 0 0 0 0 0\n' > "$tmp/after"
# window total = (110+110+1580) - (100+100+800) = 800; idle = 780 -> 97.5 percent
out=$(check) || fail "an idle host was reported busy: $out"
case "$out" in *"97.5"*OK*) ;; *) fail "unexpected report: $out" ;; esac

# Busy: only 100 of 900 ticks idle.
printf 'cpu  500 0 500 900 0 0 0 0 0 0\n' > "$tmp/after"
out=$(check) && fail "a busy host was reported idle: $out"
case "$out" in *"11.1"*BUSY*) ;; *) fail "unexpected report: $out" ;; esac

# iowait counts as idle; a lower threshold can be asked for.
printf 'cpu  500 0 500 450 450 0 0 0 0 0\n' > "$tmp/after"
out=$(check -t 5) || fail "iowait was not counted as idle: $out"

# The threshold is checked.
out=$(check -t 95 2>&1) && fail "a 10 percent idle host passed a 95 percent threshold: $out"

# Bad arguments and a missing stat file are errors (exit 2), not a pass.
check -t abc >/dev/null 2>&1 && fail "a bad threshold was accepted"
check -w 0 >/dev/null 2>&1 && fail "a zero window was accepted"
IDLE_CHECK_STAT="$tmp/nonexistent" sh "$here/idle-check.sh" >/dev/null 2>&1 && fail "a missing stat file was accepted"

# No time passed in the window: that is an error, never a pass.
cp "$tmp/before" "$tmp/after"
out=$(check 2>&1) && fail "an empty window was accepted: $out"

echo "idle-check test: ok"
