# syntax=docker/dockerfile:1
#
# Reddington x86 worker: the worker, the x86 gate, Wine and nothing else.
# No compiler, no game file and no secret is ever put in this image. The
# compiler and the contributor's own copy of the target executable are placed
# in the /data volume at run time (see docs/DEPLOYMENT-X86.md).
#
# Build from the repository root:
#   docker build -f docker/worker-x86/Dockerfile -t reddington-worker-x86 .

ARG GO_VERSION=1.26

# ---- Stage 1: build the Go programs -------------------------------------
FROM golang:${GO_VERSION}-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# reddington-worker must exist. reddington-x86gate is written by another work
# stream: if cmd/reddington-x86gate is not in this tree yet, the build still
# succeeds and the image has no gate. The entrypoint then reports that clearly
# and the worker still runs. Rebuild once the gate lands.
RUN set -eu; \
    mkdir -p /out; \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/reddington-worker ./cmd/reddington-worker; \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/reddington-assets ./cmd/reddington-assets; \
    if [ -d cmd/reddington-x86gate ]; then \
        CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/reddington-x86gate ./cmd/reddington-x86gate; \
    else \
        echo "NOTE: cmd/reddington-x86gate not present; building the image without the gate" >&2; \
    fi

# ---- Stage 2: Debian 12 slim with Wine ------------------------------------
# Debian 12 (Wine 8.0) on purpose: under Debian 13's Wine 10.0 the Borland C++
# 4.5 compiler crashes on every source. renovate.json holds the image below 13.
FROM debian:12-slim

ARG WORKER_UID=10001
ENV DEBIAN_FRONTEND=noninteractive

# Wine needs the i386 architecture for 32-bit Windows programs. git is how the
# worker obtains the public project repository. tini is PID 1.
RUN set -eu; \
    dpkg --add-architecture i386; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        ca-certificates curl git tini wine wine32:i386 libwine:i386; \
    rm -rf /var/lib/apt/lists/*

RUN useradd --uid "${WORKER_UID}" --no-create-home --home-dir /data/home --shell /usr/sbin/nologin worker; \
    install -d -o worker -g worker -m 0755 /data /opt/wineprefix-seed

COPY --from=build /out/ /usr/local/bin/
# The signature stores lie beside the gate, where identify and survey look for them.
COPY signatures/ /usr/local/bin/signatures/
COPY docker/worker-x86/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY docker/worker-x86/open-loop.sh /usr/local/bin/open-loop.sh
COPY docker/worker-x86/loop.sh /usr/local/bin/loop.sh
COPY docker/worker-x86/compiler.sh /usr/local/bin/compiler.sh
COPY docker/worker-x86/config.sh /usr/local/bin/config.sh
COPY docker/worker-x86/checkout.sh /usr/local/bin/checkout.sh
COPY docker/worker-x86/contributor.sh /usr/local/bin/contributor.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/open-loop.sh /usr/local/bin/loop.sh /usr/local/bin/compiler.sh /usr/local/bin/config.sh /usr/local/bin/checkout.sh /usr/local/bin/contributor.sh

USER worker
# The worker writes assets and state under XDG paths (internal/platform/paths.go), and the
# root filesystem is read-only at run time, so every such path points into the /data volume.
ENV WINEDEBUG=-all \
    WINEDLLOVERRIDES="mscoree,mshtml=" \
    WINESEED=/opt/wineprefix-seed \
    WINEPREFIX=/data/wineprefix \
    HOME=/data/home \
    XDG_CONFIG_HOME=/data/xdg/config \
    XDG_CACHE_HOME=/data/xdg/cache \
    XDG_STATE_HOME=/data/xdg/state \
    REDDINGTON_CONTRIBUTOR_KEY_FILE=/data/contributor.key

# Initialise the Wine prefix at build time in a path the worker user owns.
# The root filesystem is read-only at run time, so the entrypoint copies this
# seed into the /data volume on first start and Wine uses the copy.
# First choice is a pure 32-bit prefix (WINEARCH=win32). If Wine cannot create
# one, fall back to a mixed prefix. The architecture actually created is read
# back from the "#arch=" line of system.reg and saved in /opt/wineprefix-seed/.arch.
RUN set -eu; \
    mkdir -p "$HOME" "$XDG_CACHE_HOME"; \
    export WINEPREFIX=/opt/wineprefix-seed; \
    WINEARCH=win32 wineboot --init >/tmp/wineboot.log 2>&1 || true; \
    wineserver -w || true; \
    if ! grep -q '^#arch=win32' "$WINEPREFIX/system.reg" 2>/dev/null; then \
        echo "WINEARCH=win32 did not produce a win32 prefix, falling back to a mixed prefix" >&2; \
        cat /tmp/wineboot.log >&2 || true; \
        find "$WINEPREFIX" -mindepth 1 -delete; \
        wineboot --init; \
        wineserver -w || true; \
    fi; \
    rm -f /tmp/wineboot.log; \
    sed -n 's/^#arch=//p' "$WINEPREFIX/system.reg" > "$WINEPREFIX/.arch"; \
    echo "wine prefix arch: $(cat "$WINEPREFIX/.arch")"

WORKDIR /data
VOLUME ["/data"]
# tini -s: also works when the runtime adds its own init (compose "init: true").
ENTRYPOINT ["/usr/bin/tini", "-s", "--", "/usr/local/bin/entrypoint.sh"]
