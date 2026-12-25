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

# A plain http coordinator is refused unless REDDINGTON_ALLOW_HTTP opts in; the worker itself then checks that the host is
# on a private network (config.HTTPHostAllowed), so the script does not repeat that rule.
msg=$(run ENTRYPOINT_NICED=1 REDDINGTON_SERVER_URL=http://coordinator:7071 REDDINGTON_PROJECT_REPO=https://example.org/p) &&
    fail "a plain http coordinator was accepted without REDDINGTON_ALLOW_HTTP"
case "$msg" in *"REDDINGTON_ALLOW_HTTP"*) ;; *) fail "the http refusal does not name REDDINGTON_ALLOW_HTTP: $msg" ;; esac
msg=$(run ENTRYPOINT_NICED=1 REDDINGTON_ALLOW_HTTP=true REDDINGTON_SERVER_URL=http://coordinator:7071 \
    REDDINGTON_PROJECT_REPO=https://example.org/p DATA="$tmp/nodata") || true
case "$msg" in *"must start with https"*|*"REDDINGTON_ALLOW_HTTP"*) fail "REDDINGTON_ALLOW_HTTP=true did not let http through: $msg" ;; esac
msg=$(run ENTRYPOINT_NICED=1 REDDINGTON_SERVER_URL=http://coordinator:7071 REDDINGTON_PROJECT_REPO=http://example.org/p \
    REDDINGTON_ALLOW_HTTP=true) && fail "an http project repository was accepted"
case "$msg" in *"REDDINGTON_PROJECT_REPO must be an https"*) ;; *) fail "the repository is not still https only: $msg" ;; esac

# The commit is the coordinator's: REDDINGTON_PROJECT_REF, which once named it, stops the start instead of being ignored.
msg=$(run ENTRYPOINT_NICED=1 REDDINGTON_SERVER_URL=https://coordinator.example.org REDDINGTON_PROJECT_REPO=https://example.org/p \
    REDDINGTON_PROJECT_REF=main) && fail "REDDINGTON_PROJECT_REF was accepted"
case "$msg" in *"REDDINGTON_PROJECT_REF is no longer read"*) ;; *) fail "no clear error for REDDINGTON_PROJECT_REF: $msg" ;; esac

echo "entrypoint test: ok"
