# syntax=docker/dockerfile:1
#
# Reddington coordinator server. Built and published by CI; hosts only pull it.
# The image holds the server binary and a tiny entrypoint, and no secret, project config or key.
# State (config, ledger, signing key, base commits and the coordinator's clones of the project repositories) lives in the
# /var/lib/reddington volume. git is installed because the coordinator fetches each project's public repository and reads its
# lists with `git show`; it holds no credential.
#
# Build context is the repository root:
#   docker build -f docker/server/Dockerfile .

ARG GO_VERSION=1.26

# ---- Stage 1: build the server ------------------------------------------
FROM golang:${GO_VERSION}-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/reddington-server ./cmd/reddington-server

# ---- Stage 2: Debian 12 slim, non-root ------------------------------------
FROM debian:12-slim

ARG SERVER_UID=10002

RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates git tini; \
    rm -rf /var/lib/apt/lists/*; \
    useradd --uid "${SERVER_UID}" --no-create-home --home-dir /var/lib/reddington --shell /usr/sbin/nologin reddington; \
    install -d -o reddington -g reddington -m 0700 /var/lib/reddington /var/lib/reddington/state

COPY --from=build /out/reddington-server /usr/local/bin/reddington-server
COPY docker/server/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

USER reddington
ENV REDDINGTON_CONFIG=/var/lib/reddington/server.json
VOLUME ["/var/lib/reddington"]
EXPOSE 7071
# tini -s: also works when the runtime adds its own init (compose "init: true").
ENTRYPOINT ["/usr/bin/tini", "-s", "--", "/usr/local/bin/entrypoint.sh"]
