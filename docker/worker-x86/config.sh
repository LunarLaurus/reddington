#!/bin/sh
# Find the project config of the Reddington x86 worker. Sourced by entrypoint.sh; also usable on its own for a test.
#
# resolve_config sets and exports PROJECT_CONFIG, the config file the worker reads, or stops the start with a clear error. It
# looks, in order, at:
#
#   1. REDDINGTON_CONFIG, when set. It must exist: a wrong path is an error, never a silent fall back.
#   2. $DATA/config.toml, the host's own config in the volume. The filled host template (docs/templates/widget-workshop/) lives
#      here: it names the coordinator's server URL, which does not belong in a public project repository.
#   3. $TREE/.reddington/config.toml, the config the project repository itself carries.
#
# The coordinator must have registered the hash of the config that is used. Variables: DATA and TREE (the volume, the checkout).

config_fail() {
    echo "entrypoint: error: $*" >&2
    exit 64
}

resolve_config() {
    if [ -n "${REDDINGTON_CONFIG:-}" ]; then
        [ -f "$REDDINGTON_CONFIG" ] || config_fail "REDDINGTON_CONFIG is set to $REDDINGTON_CONFIG, which is not a file"
        PROJECT_CONFIG="$REDDINGTON_CONFIG"
    elif [ -f "$DATA/config.toml" ]; then
        PROJECT_CONFIG="$DATA/config.toml"
    elif [ -f "$TREE/.reddington/config.toml" ]; then
        PROJECT_CONFIG="$TREE/.reddington/config.toml"
    else
        config_fail "there is no project config: $DATA/config.toml does not exist, REDDINGTON_CONFIG is not set, and the project" \
            "repository has no .reddington/config.toml. Fill in docs/templates/widget-workshop/config.toml.template on the host" \
            "and put it at $DATA/config.toml (see docs/DEPLOYMENT-X86.md)."
    fi
    export PROJECT_CONFIG
    echo "entrypoint: using the project config $PROJECT_CONFIG"
}
