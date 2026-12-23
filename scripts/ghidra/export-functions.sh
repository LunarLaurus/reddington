#!/bin/sh
# Find every function of an x86 executable with Ghidra's headless analyser and write two files:
#   <out>.jsonl   one record per function: entry, extent, size, name and where it came from, thunk flag, calling convention,
#                 callers, callees, instruction and x87 counts (ExportFunctions.java; addresses and counts only, no bytes)
#   <out>.txt     the entry addresses alone, one per line, the "ghidra_functions.txt" a decomp's progress tool counts against
#
# Usage: sh scripts/ghidra/export-functions.sh [-m HEAP] [-c CPUS] EXE OUT
#   -m HEAP   Java heap for the analyser (default 1500M); the analysis of a 1 MB exe fits in that
#   -c CPUS   analyser threads (default 2)
# Needs GHIDRA_HOME (the folder holding support/analyzeHeadless). The Ghidra project is made in a temporary folder and deleted.
set -eu

heap=1500M
cpus=2
while getopts m:c: opt; do
    case $opt in
        m) heap=$OPTARG ;;
        c) cpus=$OPTARG ;;
        *) echo "usage: $0 [-m HEAP] [-c CPUS] EXE OUT" >&2; exit 2 ;;
    esac
done
shift $((OPTIND - 1))
[ $# -eq 2 ] || { echo "usage: $0 [-m HEAP] [-c CPUS] EXE OUT" >&2; exit 2; }
exe=$1
out=$2
[ -f "$exe" ] || { echo "export-functions: no such file: $exe" >&2; exit 2; }
: "${GHIDRA_HOME:?export-functions: set GHIDRA_HOME to the Ghidra folder}"

here=$(cd "$(dirname "$0")" && pwd)
headless="$GHIDRA_HOME/support/analyzeHeadless"
[ -x "$headless" ] || headless="$GHIDRA_HOME/support/analyzeHeadless.bat"
project=$(mktemp -d)
trap 'rm -rf "$project"' EXIT

MAXMEM=$heap "$headless" "$project" export -import "$exe" -scriptPath "$here" \
    -postScript ExportFunctions.java "$out.jsonl" -deleteProject -max-cpu "$cpus" > "$project/log" 2>&1 || {
    echo "export-functions: the analyser failed; its last lines:" >&2
    tail -5 "$project/log" >&2
    exit 1
}
[ -s "$out.jsonl" ] || { echo "export-functions: the analyser wrote no functions" >&2; exit 1; }

# The entry list: the "entry" field of each record, sorted, one per line under a header. A 32-bit program has flat addresses
# (0x00401000); a 16-bit one has segment:offset addresses as Ghidra writes them (0x1000:0034).
{
    echo "# Function starts of $(basename "$exe") from a Ghidra headless analysis, one per line."
    sed -n 's/^{"entry":"\(0x[0-9a-fA-F]*\(:[0-9a-fA-F]*\)*\)".*/\1/p' "$out.jsonl" | sort -u
} > "$out.txt"
count=$(grep -c '^0x' "$out.txt" || true)
echo "export-functions: $count functions in $out.jsonl and $out.txt"
