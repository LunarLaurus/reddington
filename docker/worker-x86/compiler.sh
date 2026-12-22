#!/bin/sh
# Find, or fetch, the compiler directory of the Reddington x86 worker. Sourced by entrypoint.sh; also usable on its own for a test.
#
# resolve_compiler sets and exports COMPILER_DIR, the directory the worker and the gate use as --toolchain-dir, or stops the
# start with a clear error. It tries, in order:
#
#   1. $DATA/compiler, when it holds anything: a compiler the operator staged with scripts/worker-x86/stage-compiler.sh.
#      It is used exactly as it is.
#   2. An asset manifest of the HOST: the path in REDDINGTON_ASSET_MANIFEST, else $DATA/assets.json. The project checkout's
#      .reddington/assets.json is deliberately never used: whoever can edit the repository could point the download, and the
#      host's storage token, at a server of their choosing. REDDINGTON_COMPILER_ASSET names the manifest entry that holds the
#      compiler (required with a manifest). reddington-assets downloads it (the token, if the entry names a token_env of the
#      REDDINGTON_ASSET_ family, comes from the environment and is never printed), checks its size and SHA-256, and unpacks it
#      into $DATA/assets. The compiler directory is then $DATA/assets/unpacked/<asset>/<REDDINGTON_COMPILER_SUBDIR>, where the
#      subdirectory defaults to BC45. Both names must be single plain path components.
#
# Variables: DATA (the volume). ASSETS_BIN is the installer program (default reddington-assets); a test points it at a stub.

compiler_fail() {
    echo "entrypoint: error: $*" >&2
    exit 64
}

# plain_name VARIABLE VALUE: VALUE must be one plain path component: no slash, no backslash, never . or ..
plain_name() {
    case "$2" in
        ''|*/*|*[\\]*|.|..) compiler_fail "$1 must be one plain name (no slash, backslash or ..), got '$2'" ;;
    esac
}

resolve_compiler() {
    if [ -d "$DATA/compiler" ] && [ -n "$(ls -A "$DATA/compiler" 2>/dev/null)" ]; then
        COMPILER_DIR="$DATA/compiler"
        export COMPILER_DIR
        echo "entrypoint: using the staged compiler in $COMPILER_DIR"
        return 0
    fi

    manifest="${REDDINGTON_ASSET_MANIFEST:-}"
    if [ -z "$manifest" ] && [ -f "$DATA/assets.json" ]; then
        manifest="$DATA/assets.json"
    fi
    asset="${REDDINGTON_COMPILER_ASSET:-}"
    if [ -z "$manifest" ] || [ -z "$asset" ]; then
        compiler_fail "there is no compiler: $DATA/compiler is empty, and no asset manifest names one." \
            "Either stage a compiler folder there (scripts/worker-x86/stage-compiler.sh), or provide the host's asset manifest" \
            "(REDDINGTON_ASSET_MANIFEST, or $DATA/assets.json; the project checkout's manifest is never used) and set" \
            "REDDINGTON_COMPILER_ASSET to the name of its compiler entry. See docs/DEPLOYMENT-X86.md."
    fi
    [ -f "$manifest" ] || compiler_fail "the asset manifest $manifest does not exist"

    subdir="${REDDINGTON_COMPILER_SUBDIR:-BC45}"
    plain_name REDDINGTON_COMPILER_ASSET "$asset"
    plain_name REDDINGTON_COMPILER_SUBDIR "$subdir"

    echo "entrypoint: installing the compiler asset $asset from $manifest into $DATA/assets"
    "${ASSETS_BIN:-reddington-assets}" install -manifest "$manifest" -dest "$DATA/assets" -only "$asset" ||
        compiler_fail "the compiler asset $asset could not be installed (see the lines above)"

    COMPILER_DIR="$DATA/assets/unpacked/$asset/$subdir"
    [ -d "$COMPILER_DIR" ] ||
        compiler_fail "the asset $asset is installed but $COMPILER_DIR does not exist; check the manifest's unpack_include and REDDINGTON_COMPILER_SUBDIR"
    export COMPILER_DIR
    echo "entrypoint: the compiler directory is $COMPILER_DIR"
}
