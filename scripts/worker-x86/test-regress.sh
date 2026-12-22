#!/bin/sh
# Test of regress.sh with a stub docker and stub /proc/stat files. No docker, no network. Run:
#   sh scripts/worker-x86/test-regress.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"
cat > "$tmp/bin/docker" <<STUB
#!/bin/sh
printf '%s\n' "\$*" >> "$tmp/docker-calls"
STUB
cat > "$tmp/sleep" <<STUB
#!/bin/sh
cp "$tmp/after" "$tmp/stat"
STUB
chmod +x "$tmp/bin/docker" "$tmp/sleep"
fail() { echo "FAIL: $*" >&2; exit 1; }

printf 'cpu  100 0 100 800 0 0 0 0 0 0\n' > "$tmp/before"
# The script is told its docker by X86_DOCKER, an explicit path to the stub, and the test's PATH holds no docker at all, so
# a missing or unset stub can never fall through to a real docker. The test refuses to run unless the stub is the one in use.
STUB_DOCKER="$tmp/bin/docker"
[ -x "$STUB_DOCKER" ] || fail "the stub docker is not executable"
run() {
    cp "$tmp/before" "$tmp/stat"
    env -i PATH=/usr/bin:/bin X86_DOCKER="$STUB_DOCKER" IDLE_CHECK_STAT="$tmp/stat" IDLE_CHECK_SLEEP="$tmp/sleep"         REDDINGTON_PROJECT_REPO=https://example.org/p.git "$@" sh "$here/regress.sh" 2>&1
}
! PATH=/usr/bin:/bin command -v docker >/dev/null 2>&1 || fail "a real docker is on the test's PATH"

# Idle host: docker runs once, with the approved caps, at niceness 19, and removes its container.
printf 'cpu  110 0 110 1580 0 0 0 0 0 0\n' > "$tmp/after"
out=$(run) || fail "an idle host was refused: $out"
[ "$(grep -c '^run ' "$tmp/docker-calls")" -eq 1 ] || fail "docker did not run exactly once"
calls=$(cat "$tmp/docker-calls")
for want in "run --rm" "--cpus 16" "--cpu-shares 2" "--memory 16g" "--read-only" "--cap-drop ALL" "no-new-privileges" \
    "-v reddington-worker-x86-data:/data" "nice -n 19" "reddington-x86gate regress" "--runner wine" "--strict-paths" "REGRESS_JOBS=2"; do
    case "$calls" in *"$want"*) ;; *) fail "the docker command lacks '$want': $calls" ;; esac
done
# The pin of the function list comes from the host's own config in the volume, then the checkout's.
# shellcheck disable=SC2016
case "$calls" in *'$DATA/config.toml'*'$DATA/tree/.reddington/config.toml'*) ;; *) fail "the config lookup order is missing: $calls" ;; esac
case "$calls" in *"-e REDDINGTON_CONFIG"*) ;; *) fail "REDDINGTON_CONFIG is not passed on: $calls" ;; esac
case "$calls" in *"--privileged"*|*"--net=host"*|*"--network host"*) fail "an unsafe docker option: $calls" ;; esac

# The caps can be lowered, never raised past 16 cores.
rm -f "$tmp/docker-calls"
run X86_WORKER_CPUS=4 >/dev/null || fail "lower caps were refused"
grep -q -- "--cpus 4" "$tmp/docker-calls" || fail "X86_WORKER_CPUS=4 was not used"
rm -f "$tmp/docker-calls"
out=$(run X86_WORKER_CPUS=32) && fail "more than 16 cores was accepted: $out"
[ ! -e "$tmp/docker-calls" ] || fail "docker ran with 32 cores"
rm -f "$tmp/docker-calls"
out=$(run X86_WORKER_CPU_SHARES=1024) && fail "cpu shares above 2 were accepted: $out"
[ ! -e "$tmp/docker-calls" ] || fail "docker ran with 1024 shares"

# Without X86_DOCKER and without a docker on PATH the script stops; it does not look anywhere else.
rm -f "$tmp/docker-calls"
printf 'cpu  110 0 110 1580 0 0 0 0 0 0
' > "$tmp/after"
out=$(run X86_DOCKER=/nonexistent/docker) && fail "a missing docker was accepted: $out"
case "$out" in *"docker is not installed"*) ;; *) fail "no clear error for a missing docker: $out" ;; esac
[ ! -e "$tmp/docker-calls" ] || fail "the stub ran although X86_DOCKER pointed elsewhere"

# Busy host: no docker at all, and the reason is printed.
printf 'cpu  500 0 500 900 0 0 0 0 0 0\n' > "$tmp/after"
rm -f "$tmp/docker-calls"
out=$(run) && fail "a busy host was accepted: $out"
[ ! -e "$tmp/docker-calls" ] || fail "docker ran on a busy host"
case "$out" in *BUSY*) ;; *) fail "the busy report is missing: $out" ;; esac

# The part that runs inside the container (regress-inner.sh) is run here against a fake data directory with a stub gate.
inner="$here/regress-inner.sh"
data="$tmp/data"
mkdir -p "$data/tree/.git" "$data/tree/.reddington" "$data/compiler" "$tmp/tmpdir" "$tmp/wine" "$tmp/gatebin"
: > "$data/target"
touch "$tmp/wine/system.reg"
printf '[[function]]\nname = "ww_1"\n' > "$data/tree/.reddington/functions.toml"
printf '[[symbol]]\nname = "_g"\naddress = "0x00401000"\n' > "$data/tree/.reddington/symbols.toml"
cat > "$tmp/gatebin/reddington-x86gate" <<STUB
#!/bin/sh
printf '%s\n' "\$*" >> "$tmp/gate-calls"
STUB
chmod +x "$tmp/gatebin/reddington-x86gate"
fpin=$(printf 'f' | sha256sum | cut -d' ' -f1)
spin=$(printf 's' | sha256sum | cut -d' ' -f1)
inner_run() {
    rm -f "$tmp/gate-calls"
    env -i PATH="$tmp/gatebin:/usr/bin:/bin" REGRESS_DATA="$data" REGRESS_TMP="$tmp/tmpdir" WINEPREFIX="$tmp/wine" \
        REGRESS_COMPILER_DIR="$data/compiler" REGRESS_JOBS=2 REDDINGTON_CONFIG="$data/config.toml" sh "$inner" 2>&1
}
# A config without a symbol map: the gate gets no --symbols.
printf '[work]\nfunctions = "functions.toml"\nfunctions_sha256 = "%s"\n' "$fpin" > "$data/config.toml"
inner_run >/dev/null || fail "a config without a symbol map was refused"
grep -q -- "--functions-sha256 $fpin" "$tmp/gate-calls" || fail "the function pin was not passed: $(cat "$tmp/gate-calls")"
grep -q -- '--symbols ' "$tmp/gate-calls" && fail "--symbols was passed although the config names no map"
# A config that pins a symbol map: the gate gets the file from the checkout and the config's pin.
printf '[work]\nfunctions = "functions.toml"\nfunctions_sha256 = "%s"\nsymbols = "symbols.toml"\nsymbols_sha256 = "%s"\n' "$fpin" "$spin" > "$data/config.toml"
inner_run >/dev/null || fail "a config with a symbol map was refused"
grep -q -- "--symbols $tmp/tmpdir/symbols.toml --symbols-sha256 $spin" "$tmp/gate-calls" || fail "the symbol map was not passed: $(cat "$tmp/gate-calls")"
[ -f "$tmp/tmpdir/symbols.toml" ] || fail "the symbol map was not copied out of the checkout"
# A pinned map that is not in the checkout stops the run before the gate, and the message names the file.
rm "$data/tree/.reddington/symbols.toml"
status=0
out=$(inner_run) || status=$?
[ "$status" -eq 2 ] || fail "a pinned symbol map with no file ended with status $status, want 2: $out"
case "$out" in *"pins the symbol map .reddington/symbols.toml"*) ;; *) fail "the missing symbol map is not named: $out" ;; esac
[ ! -e "$tmp/gate-calls" ] || fail "the gate ran without the pinned symbol map"
printf '[[symbol]]\nname = "_g"\naddress = "0x00401000"\n' > "$data/tree/.reddington/symbols.toml"
# Half a declaration, or a path instead of a file name, is refused.
printf '[work]\nfunctions = "functions.toml"\nfunctions_sha256 = "%s"\nsymbols = "symbols.toml"\n' "$fpin" > "$data/config.toml"
out=$(inner_run) && fail "symbols without symbols_sha256 was accepted: $out"
[ ! -e "$tmp/gate-calls" ] || fail "the gate ran with half a symbol map declaration"
printf '[work]\nfunctions = "functions.toml"\nfunctions_sha256 = "%s"\nsymbols = "../symbols.toml"\nsymbols_sha256 = "%s"\n' "$fpin" "$spin" > "$data/config.toml"
printf '[[symbol]]
name = "_g"
address = "0x00401000"
' > "$data/tree/symbols.toml"  # where ../symbols.toml would point
status=0
out=$(inner_run) || status=$?
[ "$status" -eq 2 ] || fail "a symbol map path ended with status $status, want 2: $out"
case "$out" in *"bare file name"*) ;; *) fail "the path is not refused as a path: $out" ;; esac
[ ! -e "$tmp/gate-calls" ] || fail "the gate ran with a symbol map path"

echo "regress test: ok"
