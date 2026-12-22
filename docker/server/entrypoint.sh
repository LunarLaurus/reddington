#!/bin/sh
# Start reddington-server. On the first start, write a config that binds all interfaces of the container
# (the default config binds loopback, which nothing outside the container could reach) and keeps its state
# in the volume. The compose file publishes no port, so only the compose network reaches the listener.
# An existing config is never changed.
set -eu

cfg="${REDDINGTON_CONFIG:-/var/lib/reddington/server.json}"

if [ ! -f "$cfg" ]; then
    umask 077
    printf '%s\n' '{' \
        '  "listen_address": "0.0.0.0:7071",' \
        '  "signing_key_path": "/var/lib/reddington/state/signing.key",' \
        '  "state_dir": "/var/lib/reddington/state",' \
        '  "lease_ttl_seconds": 300,' \
        '  "projects": []' \
        '}' > "$cfg"
    echo "entrypoint: wrote a first-start config to $cfg" >&2
fi

exec /usr/local/bin/reddington-server --config "$cfg"
