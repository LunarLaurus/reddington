#!/bin/sh
# Test of loop.sh, the loop of entrypoint.sh: a cycle that ends with status 64 (a setting or a pinned file is wrong) stops the
# container even when it would otherwise sleep and go on; any other status goes on after the sleep. No docker, no network.
# Run:  sh docker/worker-x86/test-loop.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

# shellcheck disable=SC1091
. "$here/loop.sh"

# run_once stub: ends with the statuses listed in $tmp/plan, one per cycle, and with 99 when the plan is used up (a test that
# reaches it has looped too long).
cat > "$tmp/plan" <<EOF
EOF
cycles=0
run_once() {
    cycles=$((cycles + 1))
    echo "$cycles" > "$tmp/cycles"
    status=$(sed -n "${cycles}p" "$tmp/plan")
    [ -n "$status" ] || exit 99
    return "$status"
}

try() {
    printf '%s\n' "$@" > "$tmp/plan"
    cycles=0
    status=0
    ( run_loop ) >/dev/null 2>&1 || status=$?
    echo "$status"
}

# 64 stops the loop at once, with sleeping enabled: one cycle, exit status 64.
# shellcheck disable=SC2034 # read by run_loop
sleep_seconds=1
got=$(try 64)
[ "$got" = 64 ] || fail "a cycle ending with 64 gave exit status $got, want 64"
[ "$(cat "$tmp/cycles")" = 1 ] || fail "the loop ran $(cat "$tmp/cycles") cycles after a 64"

# Any other failure goes on: 1, then 0, then 64 stops it on the third cycle.
got=$(try 1 0 64)
[ "$got" = 64 ] || fail "the loop gave exit status $got, want 64 from the third cycle"
[ "$(cat "$tmp/cycles")" = 3 ] || fail "the loop ran $(cat "$tmp/cycles") cycles, want 3"

# Without a sleep the loop runs one cycle and exits with its status, as before.
# shellcheck disable=SC2034
sleep_seconds=0
got=$(try 3)
[ "$got" = 3 ] || fail "with no sleep the exit status was $got, want 3"
[ "$(cat "$tmp/cycles")" = 1 ] || fail "with no sleep the loop ran $(cat "$tmp/cycles") cycles"

echo "loop test: ok"
