#!/bin/sh
# Run the x86 worker with docker run. Same settings as docker-compose.worker-x86.yml.
# Required in the environment: REDDINGTON_SERVER_URL, REDDINGTON_PROJECT_REPO,
# REDDINGTON_CONTRIBUTOR_ID, and REDDINGTON_SUBMISSION_KEY or REDDINGTON_SUBMISSION_KEY_FILE.
# Caps (environment, defaults shown): X86_WORKER_CPUS=16 X86_WORKER_CPU_SHARES=2
# X86_WORKER_MEMORY=16g X86_WORKER_PIDS=2048 X86_WORKER_TMP_SIZE=4g
# X86_WORKER_IMAGE=registry.example.com/reddington/reddington-worker-x86:latest X86_WORKER_VOLUME=reddington-worker-x86-data
# X86_WORKER_NAME=reddington-worker-x86
# Extra arguments are passed to docker run before the image name.
set -eu

image="${X86_WORKER_IMAGE:-registry.example.com/reddington/reddington-worker-x86:latest}"
volume="${X86_WORKER_VOLUME:-reddington-worker-x86-data}"
name="${X86_WORKER_NAME:-reddington-worker-x86}"
cpus="${X86_WORKER_CPUS:-16}"
shares="${X86_WORKER_CPU_SHARES:-2}"
memory="${X86_WORKER_MEMORY:-16g}"
pids="${X86_WORKER_PIDS:-2048}"
tmpsize="${X86_WORKER_TMP_SIZE:-4g}"

command -v docker >/dev/null 2>&1 || { echo "run: docker is not installed" >&2; exit 1; }
for var in REDDINGTON_SERVER_URL REDDINGTON_PROJECT_REPO REDDINGTON_CONTRIBUTOR_ID; do
    eval "value=\${$var:-}"
    [ -n "$value" ] || { echo "run: $var is not set" >&2; exit 1; }
done

if [ -z "${REDDINGTON_SUBMISSION_KEY:-}" ] && [ -z "${REDDINGTON_SUBMISSION_KEY_FILE:-}" ]; then
    echo "run: set REDDINGTON_SUBMISSION_KEY, or REDDINGTON_SUBMISSION_KEY_FILE with the file mounted" >&2
    exit 1
fi

echo "run: applying caps: cpus=$cpus cpu-shares=$shares memory=$memory memory-swap=$memory pids-limit=$pids" \
    "read-only-rootfs=yes tmpfs=/tmp:size=$tmpsize volume=$volume:/data"

# -e NAME without a value copies it from this shell, so the key never appears on the command line.
exec docker run -d --name "$name" --init --restart unless-stopped \
    --cpus "$cpus" --cpu-shares "$shares" --memory "$memory" --memory-swap "$memory" --pids-limit "$pids" \
    --read-only --tmpfs "/tmp:rw,nosuid,size=$tmpsize" \
    --cap-drop ALL --security-opt no-new-privileges:true \
    -v "$volume:/data" \
    -e REDDINGTON_SERVER_URL -e REDDINGTON_PROJECT_REPO -e REDDINGTON_CONTRIBUTOR_ID -e REDDINGTON_SUBMISSION_KEY \
    -e REDDINGTON_PROJECT_ID -e REDDINGTON_PROJECT_REF -e REDDINGTON_LOOP_SLEEP -e REDDINGTON_GENERATOR -e REDDINGTON_FUNCTION_BATCH \
    -e REDDINGTON_NICE -e REDDINGTON_CONFIG -e REDDINGTON_ASSET_MANIFEST -e REDDINGTON_COMPILER_ASSET -e REDDINGTON_COMPILER_SUBDIR -e REDDINGTON_ASSET_TOKEN \
    --health-cmd 'kill -0 "$(cat /tmp/entrypoint.pid)"' --health-interval 60s --health-timeout 5s \
    --health-retries 3 --health-start-period 5m \
    "$@" "$image"
