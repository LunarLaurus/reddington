#!/bin/sh
# Test of the start of entrypoint.sh (niceness and required settings) with a stub nice. No docker, no network. Run:
#   sh docker/worker-x86/test-entrypoint.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"
cat > "$tmp/bin/nice" <<STUB
#!/bin/sh
printf '%s\n' "\$*" >> "$tmp/nice-calls"
exit 0
STUB
chmod +x "$tmp/bin/nice"

fail() { echo "FAIL: $*" >&2; exit 1; }
run() { env -i PATH="$tmp/bin:/usr/bin:/bin" "$@" sh "$here/entrypoint.sh" 2>&1; }

# The default is niceness 19.
rm -f "$tmp/nice-calls"
run >/dev/null || true
grep -q '^-n 19 ' "$tmp/nice-calls" || fail "the default niceness is not 19: $(cat "$tmp/nice-calls" 2>/dev/null)"

# A chosen niceness is passed through.
rm -f "$tmp/nice-calls"
run REDDINGTON_NICE=7 >/dev/null || true
grep -q '^-n 7 ' "$tmp/nice-calls" || fail "REDDINGTON_NICE=7 was not used"

# 0 turns it off: nice is not run and the start goes on to check its settings.
rm -f "$tmp/nice-calls"
msg=$(run REDDINGTON_NICE=0) && fail "an empty setup was accepted"
[ ! -e "$tmp/nice-calls" ] || fail "nice ran although REDDINGTON_NICE=0"
case "$msg" in *"required variable"*) ;; *) fail "the start did not reach the required-variable check: $msg" ;; esac

# The re-executed copy does not nice again.
rm -f "$tmp/nice-calls"
run ENTRYPOINT_NICED=1 >/dev/null || true
[ ! -e "$tmp/nice-calls" ] || fail "a niced copy niced itself again"

# Bad values are refused before anything else.
for bad in abc 20 -3; do
    msg=$(run "REDDINGTON_NICE=$bad") && fail "REDDINGTON_NICE='$bad' was accepted"
    case "$msg" in *"REDDINGTON_NICE must be"*) ;; *) fail "no clear error for '$bad': $msg" ;; esac
done

echo "entrypoint test: ok"
