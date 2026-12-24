#!/bin/sh
# Test of contributor.sh with a stub worker. No docker, no network. Run:  sh docker/worker-x86/test-contributor.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/data"
# The stub worker records its command line and the key file variable, prints what STUB_SAYS says and exits with STUB_STATUS.
cat > "$tmp/bin/worker" <<STUB
#!/bin/sh
echo "\$@" >> "$tmp/calls"
echo "keyfile=\${REDDINGTON_CONTRIBUTOR_KEY_FILE:-unset}" >> "$tmp/calls"
[ -z "\${STUB_SAYS:-}" ] || echo "\$STUB_SAYS" >&2
exit "\${STUB_STATUS:-0}"
STUB
chmod +x "$tmp/bin/worker"

export DATA="$tmp/data" PROJECT_CONFIG="$tmp/config.toml" REDDINGTON_SERVER_URL=https://c.example WORKER_BIN="$tmp/bin/worker"
# shellcheck disable=SC1091
. "$here/contributor.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }

# No key needed (the worker says 0): the start goes on, with the key file defaulted under the data volume.
rm -f "$tmp/calls"
STUB_STATUS=0 check_contributor_key || fail "a project that needs no key stopped the start"
grep -q -- "preflight --config $tmp/config.toml --server https://c.example" "$tmp/calls" || fail "wrong preflight command: $(cat "$tmp/calls")"
grep -q "keyfile=$tmp/data/contributor.key" "$tmp/calls" || fail "the key file does not default to the data volume: $(cat "$tmp/calls")"

# The registered project id is passed when it is set, and a chosen key file is kept.
rm -f "$tmp/calls"
REDDINGTON_PROJECT_ID=reg-id REDDINGTON_CONTRIBUTOR_KEY_FILE=/keys/mine STUB_STATUS=0 check_contributor_key || fail "a chosen key file stopped the start"
grep -q -- "--project-id reg-id" "$tmp/calls" || fail "the project id was not passed"
grep -q "keyfile=/keys/mine" "$tmp/calls" || fail "the chosen key file was replaced"

# A key is needed and missing (64): the start stops with 64 and says how to fix it.
msg=$( (STUB_STATUS=64 STUB_SAYS="preflight: project needs a key" check_contributor_key) 2>&1) && status=0 || status=$?
[ "$status" -eq 64 ] || fail "exit status $status, want 64"
case "$msg" in *"reddington-worker connect"*"reddington-server approve"*) ;; *) fail "the message does not name connect and approve: $msg" ;; esac

# The coordinator could not be asked (1): a warning, and the start goes on.
msg=$( (STUB_STATUS=1 check_contributor_key) 2>&1) || fail "an unreachable coordinator stopped the start"
case "$msg" in *warning*) ;; *) fail "no warning for an unchecked project: $msg" ;; esac

# No seed or key ever appears on the command line the worker is given.
grep -qi "seed\|submission" "$tmp/calls" && fail "something key-like is on the worker command line"
# The preflight says "required and in place" with 10: the start is keyed, and the project key is not needed.
rm -f "$tmp/calls"
CONTRIBUTOR_KEYED=
STUB_STATUS=10 check_contributor_key || fail "a keyed project stopped the start"
[ "${CONTRIBUTOR_KEYED:-}" = 1 ] || fail "status 10 did not mark the start as keyed"
STUB_STATUS=0 check_contributor_key
[ -z "${CONTRIBUTOR_KEYED:-}" ] || fail "status 0 left the start marked as keyed"

# Keyed start: neither the submission key nor a contributor name is required, and the project key is NOT left in the environment.
CONTRIBUTOR_KEYED=1
msg=$( (env -u REDDINGTON_SUBMISSION_KEY -u REDDINGTON_SUBMISSION_KEY_FILE -u REDDINGTON_CONTRIBUTOR_ID sh -c ". '$here/contributor.sh'; CONTRIBUTOR_KEYED=1; require_worker_credentials; echo ok") 2>&1)     || fail "a keyed start asked for the submission key: $msg"
msg=$(REDDINGTON_SUBMISSION_KEY=SEEDVALUE REDDINGTON_SUBMISSION_KEY_FILE=/x sh -c ". '$here/contributor.sh'; CONTRIBUTOR_KEYED=1; require_worker_credentials; echo \"key=\${REDDINGTON_SUBMISSION_KEY:-unset} file=\${REDDINGTON_SUBMISSION_KEY_FILE:-unset}\"" 2>&1)
case "$msg" in *"key=unset file=unset"*) ;; *) fail "the project key stayed in the environment of a keyed start: $msg" ;; esac
case "$msg" in *SEEDVALUE*) fail "the project key was printed: $msg" ;; esac
CONTRIBUTOR_KEYED=

# Not keyed (no contributor key needed): the submission key and the contributor name are required as before, exit 64.
for missing in REDDINGTON_SUBMISSION_KEY REDDINGTON_CONTRIBUTOR_ID; do
    other=REDDINGTON_CONTRIBUTOR_ID
    [ "$missing" = REDDINGTON_CONTRIBUTOR_ID ] && other=REDDINGTON_SUBMISSION_KEY
    msg=$( (env -u REDDINGTON_SUBMISSION_KEY -u REDDINGTON_SUBMISSION_KEY_FILE -u REDDINGTON_CONTRIBUTOR_ID "$other=value" sh -c ". '$here/contributor.sh'; require_worker_credentials; echo ok") 2>&1) && status=0 || status=$?
    [ "$status" -eq 64 ] || fail "without $missing the start exited $status, want 64: $msg"
    case "$msg" in *"$missing"*) ;; *) fail "the message does not name $missing: $msg" ;; esac
done
# ... and a key from a file is read into the environment only in this mode.
printf 'FILESEED' > "$tmp/keyfile"
msg=$(env -u REDDINGTON_SUBMISSION_KEY REDDINGTON_SUBMISSION_KEY_FILE="$tmp/keyfile" REDDINGTON_CONTRIBUTOR_ID=ada sh -c ". '$here/contributor.sh'; require_worker_credentials; echo \"key=\$REDDINGTON_SUBMISSION_KEY\"" 2>&1)
case "$msg" in *"key=FILESEED"*) ;; *) fail "the key file was not read for an unkeyed start: $msg" ;; esac

# The image names the key file for every process, so a `connect` run with --entrypoint reddington-worker writes the key where
# the loop reads it; without this, connect writes to its own default under XDG_CONFIG_HOME and the loop finds no key.
grep -q 'REDDINGTON_CONTRIBUTOR_KEY_FILE=/data/contributor.key' "$here/Dockerfile" ||
    fail "the image does not set REDDINGTON_CONTRIBUTOR_KEY_FILE to the key file the loop reads (/data/contributor.key)"

echo "contributor test: ok"
