#!/bin/sh
# Copy an already downloaded folder or file into the worker data volume, read-only,
# so a host can seed the compiler (or the target executable) without baking it into an image.
# Usage: scripts/worker-x86/stage-compiler.sh SOURCE [NAME]
#   SOURCE  a folder (the compiler) or a single file (the target executable)
#   NAME    destination under /data in the volume; default "compiler". Use "target" for the executable.
# Environment: X86_WORKER_IMAGE, X86_WORKER_VOLUME as in run.sh.
# Nothing is downloaded and nothing is stored in the image. The source is mounted read-only.
set -eu

[ $# -ge 1 ] && [ $# -le 2 ] || { echo "usage: $0 SOURCE [NAME]" >&2; exit 2; }
src="$1"
dest="${2:-compiler}"
image="${X86_WORKER_IMAGE:-reddington-worker-x86:latest}"
volume="${X86_WORKER_VOLUME:-reddington-worker-x86-data}"

case "$dest" in
    ''|*/*|.|..) echo "stage: NAME must be a single plain name, got '$dest'" >&2; exit 2 ;;
esac
[ -e "$src" ] || { echo "stage: source '$src' does not exist" >&2; exit 1; }
command -v docker >/dev/null 2>&1 || { echo "stage: docker is not installed" >&2; exit 1; }

src_abs=$(cd "$(dirname "$src")" && pwd)/$(basename "$src")

# The container sees the source at /stage-src (read-only) and writes into the volume.
# The copy is replaced as a whole and made read-only (write bits removed).
docker run --rm --entrypoint sh --cap-drop ALL --security-opt no-new-privileges:true \
    -v "$volume:/data" -v "$src_abs:/stage-src:ro" -e "STAGE_DEST=$dest" \
    "$image" -c '
set -eu
target="/data/$STAGE_DEST"
if [ -e "$target" ]; then chmod -R u+w "$target"; rm -rf "$target"; fi
cp -R /stage-src "$target"
chmod -R a-w "$target"
echo "stage: copied into the volume as /data/$STAGE_DEST"
ls -ld "$target"
'
