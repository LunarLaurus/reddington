#!/bin/sh
# Run the gate's regress over the project's matched-function list under Wine, in a one-off container with the approved caps,
# but only when the host is idle. It checks that every function of .reddington/functions.toml still compiles to the original
# bytes with the pinned compiler. Nothing is submitted; no coordinator is contacted.
#
# Needs the data volume to hold the compiler (see docs/DEPLOYMENT-X86.md) and the target executable at /data/target. The project
# checkout in /data/tree is made here when it is missing (public repository, no credentials).
#
# Environment (defaults shown):
#   REDDINGTON_PROJECT_REPO   the public project repository (required only when /data/tree does not exist yet)
#   X86_WORKER_IMAGE, X86_WORKER_VOLUME   as in run.sh
#   X86_DOCKER=docker         the docker program (a test points it at a stub by explicit path)
#   X86_WORKER_CPUS=16        at most 16 cores
#   X86_WORKER_CPU_SHARES=2   at most 2 (the lowest weight Docker allows)
#   X86_WORKER_MEMORY=16g, X86_WORKER_PIDS=2048, X86_WORKER_TMP_SIZE=4g
#   X86_REGRESS_JOBS=2        functions checked at once (1 to 4)
#   X86_COMPILER_DIR=/data/assets/unpacked/bcc4.5.iso/BC45   the compiler directory inside the volume
#   X86_IDLE_WINDOW=10, X86_IDLE_MIN_PERCENT=70   the idle check (scripts/worker-x86/idle-check.sh)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
image="${X86_WORKER_IMAGE:-registry.example.com/reddington/reddington-worker-x86:latest}"
volume="${X86_WORKER_VOLUME:-reddington-worker-x86-data}"
cpus="${X86_WORKER_CPUS:-16}"
shares="${X86_WORKER_CPU_SHARES:-2}"
memory="${X86_WORKER_MEMORY:-16g}"
pids="${X86_WORKER_PIDS:-2048}"
tmpsize="${X86_WORKER_TMP_SIZE:-4g}"
jobs="${X86_REGRESS_JOBS:-2}"
compiler_dir="${X86_COMPILER_DIR:-/data/assets/unpacked/bcc4.5.iso/BC45}"

fail() { echo "regress: $*" >&2; exit 2; }
whole() { case "$2" in ''|*[!0-9]*) fail "$1 must be a whole number, got '$2'" ;; esac; }

whole X86_WORKER_CPUS "$cpus"
whole X86_WORKER_CPU_SHARES "$shares"
whole X86_REGRESS_JOBS "$jobs"
[ "$cpus" -ge 1 ] && [ "$cpus" -le 16 ] || fail "X86_WORKER_CPUS must be 1 to 16 (the approved cap), got $cpus"
[ "$shares" -ge 2 ] && [ "$shares" -le 2 ] || fail "X86_WORKER_CPU_SHARES must be 2 (the lowest weight; the approved setting), got $shares"
[ "$jobs" -ge 1 ] && [ "$jobs" -le 4 ] || fail "X86_REGRESS_JOBS must be 1 to 4, got $jobs"
docker_bin="${X86_DOCKER:-docker}"
command -v "$docker_bin" >/dev/null 2>&1 || fail "docker is not installed ($docker_bin)"

# Never start on a busy host.
sh "$here/idle-check.sh" -w "${X86_IDLE_WINDOW:-10}" -t "${X86_IDLE_MIN_PERCENT:-70}" || {
    echo "regress: the host is not idle; not starting" >&2
    exit 1
}

echo "regress: applying caps: cpus=$cpus cpu-shares=$shares memory=$memory pids-limit=$pids nice=19 jobs=$jobs volume=$volume:/data"

# regress-inner.sh runs inside the container. It copies the function list and the symbol map out of the checkout first, because the
# gate's --strict-paths refuses a file that lies inside the working directory.
exec "$docker_bin" run --rm --init \
    --cpus "$cpus" --cpu-shares "$shares" --memory "$memory" --memory-swap "$memory" --pids-limit "$pids" \
    --read-only --tmpfs "/tmp:rw,nosuid,size=$tmpsize" \
    --cap-drop ALL --security-opt no-new-privileges:true \
    -v "$volume:/data" \
    -e REDDINGTON_PROJECT_REPO -e REDDINGTON_CONFIG -e "REGRESS_COMPILER_DIR=$compiler_dir" -e "REGRESS_JOBS=$jobs" \
    --entrypoint sh "$image" -c "$(cat "$here/regress-inner.sh")"
