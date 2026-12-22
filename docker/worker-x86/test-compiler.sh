#!/bin/sh
# Test of compiler.sh with a stub installer. No docker, no network, no compiler. Run:  sh docker/worker-x86/test-compiler.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/data" "$tmp/tree/.reddington" "$tmp/bin"

# The stub installer records its arguments and lays out the tree the real one would: <dest>/unpacked/<name>/BC45.
cat > "$tmp/bin/assets" <<STUB
#!/bin/sh
echo "\$@" >> "$tmp/calls"
[ -z "\${STUB_FAIL:-}" ] || { echo "stub: install failed" >&2; exit 1; }
dest=""; only=""
while [ \$# -gt 0 ]; do
    case "\$1" in -dest) dest=\$2; shift ;; -only) only=\$2; shift ;; esac
    shift
done
mkdir -p "\$dest/unpacked/\$only/BC45/BIN"
STUB
chmod +x "$tmp/bin/assets"

export DATA="$tmp/data" TREE="$tmp/tree" ASSETS_BIN="$tmp/bin/assets"
# shellcheck disable=SC1091
. "$here/compiler.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
unset REDDINGTON_ASSET_MANIFEST REDDINGTON_COMPILER_ASSET REDDINGTON_COMPILER_SUBDIR || true

# 1. Nothing staged and no manifest: a clear error that names both ways, never a silent warning.
msg=$( (resolve_compiler) 2>&1 ) && fail "an empty setup was accepted"
case "$msg" in *"$DATA/compiler"*) ;; *) fail "the error does not name $DATA/compiler: $msg" ;; esac
case "$msg" in *REDDINGTON_COMPILER_ASSET*) ;; *) fail "the error does not name REDDINGTON_COMPILER_ASSET: $msg" ;; esac
[ ! -s "$tmp/calls" ] 2>/dev/null || fail "the installer ran with nothing to install"

# 2. A compiler the operator staged is used as it is, and the installer is not run.
mkdir -p "$DATA/compiler/BIN"
: > "$DATA/compiler/BIN/BCC32.EXE"
resolve_compiler >/dev/null
[ "$COMPILER_DIR" = "$DATA/compiler" ] || fail "a staged compiler was not used: $COMPILER_DIR"
[ ! -e "$tmp/calls" ] || fail "the installer ran although a compiler was staged"
rm -rf "$DATA/compiler"

# 3. A manifest in the project checkout is NOT used: the checkout can be edited by anyone who can change the repository, and the
#    manifest names the download link the host's storage token is sent to. Only the host's own manifest counts.
cat > "$tmp/tree/.reddington/assets.json" <<'JSON'
[]
JSON
REDDINGTON_COMPILER_ASSET=bcc4.5.iso
export REDDINGTON_COMPILER_ASSET
msg=$( (resolve_compiler) 2>&1 ) && fail "the checkout's manifest was used"
case "$msg" in *"$DATA/assets.json"*) ;; *) fail "the error does not name $DATA/assets.json: $msg" ;; esac
[ ! -e "$tmp/calls" ] || fail "the installer ran from the checkout's manifest: $(cat "$tmp/calls")"

# 3b. REDDINGTON_ASSET_MANIFEST, the operator's own choice, is used.
echo '[]' > "$tmp/own-manifest.json"
REDDINGTON_ASSET_MANIFEST="$tmp/own-manifest.json" resolve_compiler >/dev/null
[ "$COMPILER_DIR" = "$DATA/assets/unpacked/bcc4.5.iso/BC45" ] || fail "wrong compiler dir: $COMPILER_DIR"
grep -q -- "install -manifest $tmp/own-manifest.json -dest $DATA/assets -only bcc4.5.iso" "$tmp/calls" ||
    fail "the installer was not run as expected: $(cat "$tmp/calls")"
rm -f "$tmp/calls"
rm -rf "$DATA/assets"

# 3c. Asset and subdirectory names are single plain path components.
for bad in ../escape a/b 'a\b' .. .; do
    msg=$( (REDDINGTON_COMPILER_ASSET="$bad" REDDINGTON_ASSET_MANIFEST="$tmp/own-manifest.json" resolve_compiler) 2>&1 ) && fail "asset name '$bad' was accepted"
    case "$msg" in *REDDINGTON_COMPILER_ASSET*) ;; *) fail "no clear error for asset name '$bad': $msg" ;; esac
    msg=$( (REDDINGTON_COMPILER_SUBDIR="$bad" REDDINGTON_ASSET_MANIFEST="$tmp/own-manifest.json" resolve_compiler) 2>&1 ) && fail "subdirectory '$bad' was accepted"
    case "$msg" in *REDDINGTON_COMPILER_SUBDIR*) ;; *) fail "no clear error for subdirectory '$bad': $msg" ;; esac
done
[ ! -e "$tmp/calls" ] || fail "the installer ran with a bad name: $(cat "$tmp/calls")"

# 4. A manifest in the volume wins over the checkout's, and the subdirectory can be changed.
echo '[]' > "$DATA/assets.json"
REDDINGTON_COMPILER_SUBDIR=BC50
export REDDINGTON_COMPILER_SUBDIR
mkdir -p "$DATA/assets/unpacked/bcc4.5.iso/BC50"
rm -rf "$DATA/assets/unpacked/bcc4.5.iso/BC45"
resolve_compiler >/dev/null
[ "$COMPILER_DIR" = "$DATA/assets/unpacked/bcc4.5.iso/BC50" ] || fail "the subdirectory was not honoured: $COMPILER_DIR"
grep -q -- "-manifest $DATA/assets.json " "$tmp/calls" || fail "the volume's manifest was not preferred: $(cat "$tmp/calls")"
unset REDDINGTON_COMPILER_SUBDIR
rm -f "$tmp/calls" "$DATA/assets.json"

# 5. A failing installer stops the start with its own words and does not leave a compiler dir behind.
rm -rf "$DATA/assets"
msg=$( (STUB_FAIL=1 REDDINGTON_ASSET_MANIFEST="$tmp/own-manifest.json" resolve_compiler) 2>&1 ) && fail "a failed install was accepted"
case "$msg" in *"install failed"*) ;; *) fail "the installer's error was hidden: $msg" ;; esac

# 6. The asset is installed but the tree lacks the subdirectory: say which directory is missing.
cat > "$tmp/bin/assets" <<STUB
#!/bin/sh
mkdir -p "$DATA/assets/unpacked/bcc4.5.iso"
STUB
rm -rf "$DATA/assets"
msg=$( (REDDINGTON_ASSET_MANIFEST="$tmp/own-manifest.json" resolve_compiler) 2>&1 ) && fail "a missing BC45 directory was accepted"
case "$msg" in *"$DATA/assets/unpacked/bcc4.5.iso/BC45"*) ;; *) fail "the error does not name the missing directory: $msg" ;; esac

echo "compiler test: ok"
