#!/bin/sh
# Build the Reddington x86 worker image from the repository root.
# Usage: scripts/worker-x86/build.sh [image-name]
# The image name defaults to $X86_WORKER_IMAGE or reddington-worker-x86:latest.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
image="${1:-${X86_WORKER_IMAGE:-reddington-worker-x86:latest}}"

command -v docker >/dev/null 2>&1 || { echo "build: docker is not installed" >&2; exit 1; }
[ -f "$root/docker/worker-x86/Dockerfile" ] || { echo "build: Dockerfile not found under $root" >&2; exit 1; }
if [ ! -d "$root/cmd/reddington-x86gate" ]; then
    echo "build: note: cmd/reddington-x86gate is absent, so the image will have no gate" >&2
fi

echo "build: building $image (the Wine install takes several minutes)"
docker build -f "$root/docker/worker-x86/Dockerfile" -t "$image" "$root"
echo "build: built $image"
