#!/bin/sh
# The part of regress.sh that runs inside the container. regress.sh passes this file to `sh -c`, so it needs nothing from the host
# but the environment below. A test runs it against a fake data directory.
#
#   REGRESS_COMPILER_DIR   the compiler directory (required)
#   REGRESS_JOBS           functions checked at once
#   REDDINGTON_CONFIG      the project config; default DATA/config.toml, then the checkout's
#   REDDINGTON_PROJECT_REPO  where to clone the project when DATA/tree is missing
#   REGRESS_DATA=/data, REGRESS_TMP=/tmp   where the volume is mounted and where the lists are copied to
#
# The check is offline: it contacts no coordinator, so it checks the lists of the tree as they are, at whatever commit the tree
# is. The config pins no list; the gate's --functions-sha256 and --symbols-sha256 are not passed here.
set -eu
DATA="${REGRESS_DATA:-/data}"
SCRATCH="${REGRESS_TMP:-/tmp}"
fail() { echo "regress: $*" >&2; exit 2; }

[ -d "$WINEPREFIX" ] && [ -f "$WINEPREFIX/system.reg" ] || { mkdir -p "$WINEPREFIX"; cp -a "$WINESEED/." "$WINEPREFIX/"; }
[ -e "$DATA/target" ] || fail "$DATA/target is missing; copy your own WIDGET.EXE there"
[ -d "$REGRESS_COMPILER_DIR" ] || fail "$REGRESS_COMPILER_DIR does not exist; start the worker once, or install the compiler"
if [ ! -d "$DATA/tree/.git" ]; then
    [ -n "${REDDINGTON_PROJECT_REPO:-}" ] || fail "$DATA/tree is missing; set REDDINGTON_PROJECT_REPO"
    git clone --depth 1 "$REDDINGTON_PROJECT_REPO" "$DATA/tree"
fi
cp "$DATA/tree/.reddington/functions.toml" "$SCRATCH/functions.toml"
cfg="${REDDINGTON_CONFIG:-$DATA/config.toml}"
[ -f "$cfg" ] || cfg="$DATA/tree/.reddington/config.toml"
[ -f "$cfg" ] || fail "there is no project config (REDDINGTON_CONFIG, $DATA/config.toml or the checkout)"

# A config that names a symbol map (work.symbols) is checked with it: the file comes from the checkout. A path instead of a file
# name, or a missing file, stops the run before the gate.
symbols=$(sed -n "s/^symbols = \"\(.*\)\"/\1/p" "$cfg")
if [ -n "$symbols" ]; then
    case "$symbols" in */*|*..*) fail "symbols in $cfg must be a bare file name, got $symbols" ;; esac
    [ -f "$DATA/tree/.reddington/$symbols" ] ||
        fail "the config names the symbol map .reddington/$symbols but the project tree has no such file"
    cp "$DATA/tree/.reddington/$symbols" "$SCRATCH/$symbols"
    set -- --symbols "$SCRATCH/$symbols"
else
    set --
fi
cd "$DATA/tree"
exec nice -n 19 reddington-x86gate regress --target "$DATA/target" --functions "$SCRATCH/functions.toml" "$@" \
    --compiler-dir "$REGRESS_COMPILER_DIR" --runner wine --strict-paths --flags-from-header --symbols-from-names \
    --max-masked 0 --jobs "$REGRESS_JOBS"
