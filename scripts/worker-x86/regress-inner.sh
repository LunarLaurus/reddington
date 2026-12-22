#!/bin/sh
# The part of regress.sh that runs inside the container. regress.sh passes this file to `sh -c`, so it needs nothing from the host
# but the environment below. A test runs it against a fake data directory.
#
#   REGRESS_COMPILER_DIR   the compiler directory (required)
#   REGRESS_JOBS           functions checked at once
#   REDDINGTON_CONFIG      the project config; default DATA/config.toml, then the checkout's
#   REDDINGTON_PROJECT_REPO  where to clone the project when DATA/tree is missing
#   REGRESS_DATA=/data, REGRESS_TMP=/tmp   where the volume is mounted and where the lists are copied to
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
pin=$(sed -n "s/^functions_sha256 = \"\(.*\)\"/\1/p" "$cfg")
[ -n "$pin" ] || fail "$cfg has no functions_sha256"

# A config that pins a symbol map (work.symbols and work.symbols_sha256) is checked with it: the file comes from the checkout, the
# pin from the config. Half a declaration, a path instead of a file name, or a missing file stops the run before the gate.
symbols=$(sed -n "s/^symbols = \"\(.*\)\"/\1/p" "$cfg")
symbols_pin=$(sed -n "s/^symbols_sha256 = \"\(.*\)\"/\1/p" "$cfg")
if [ -n "$symbols" ] || [ -n "$symbols_pin" ]; then
    [ -n "$symbols" ] && [ -n "$symbols_pin" ] || fail "$cfg names only one of symbols and symbols_sha256"
    case "$symbols" in */*|*..*) fail "symbols in $cfg must be a bare file name, got $symbols" ;; esac
    [ -f "$DATA/tree/.reddington/$symbols" ] ||
        fail "the config pins the symbol map .reddington/$symbols but the project tree has no such file"
    cp "$DATA/tree/.reddington/$symbols" "$SCRATCH/$symbols"
    set -- --symbols "$SCRATCH/$symbols" --symbols-sha256 "$symbols_pin"
else
    set --
fi
cd "$DATA/tree"
exec nice -n 19 reddington-x86gate regress --target "$DATA/target" --functions "$SCRATCH/functions.toml" --functions-sha256 "$pin" "$@" \
    --compiler-dir "$REGRESS_COMPILER_DIR" --runner wine --strict-paths --flags-from-header --symbols-from-names \
    --max-masked 0 --jobs "$REGRESS_JOBS"
