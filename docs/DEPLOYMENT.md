# Deploying the Reddington coordinator

The coordinator (`reddington-server`) is one process with a JSON config file and a state directory. This guide shows three
ways to expose it. Pick one; none is required. In every example `coordinator.example.org` stands for the hostname you choose
and `/var/lib/reddington` for a state directory you choose.

Every setting below is also an environment variable. The full list, with defaults, is in `docs/settings.md`.

## What the server needs

- A state directory that holds the ledger, the signing key and the admin descriptor (`state_dir`, flag `--state-dir`,
  variable `REDDINGTON_STATE_DIR`). Back it up: losing the signing key invalidates every manifest already published, and
  losing the ledger loses history.
- A config file that registers each project (see `docs/server.md`). `--config` or `REDDINGTON_SERVER_CONFIG` names it.
  Without one the server writes a default to `<user config dir>/reddington/server.json`.
- A listen address (`listen_address`, flag `--listen`, variable `REDDINGTON_LISTEN_ADDRESS`). The default is
  `127.0.0.1:7071`, reachable only from the machine itself.

The signing key is created on first start in the state directory when `signing_key_path` is empty. The signing key and the
admin descriptor (`admin.json`, which holds the admin token) are written owner-only: mode 0600 on Linux and macOS, and on
Windows a protected DACL for the server's account alone (the folder must be on an NTFS volume). A file that cannot be made
owner-only is removed and the write fails.

## Option A: a plain self-hosted run

For a LAN or a host with a public address, run the binary directly and bind where you want it.

```sh
reddington-server --config /etc/reddington/server.json --listen 0.0.0.0:7071 --state-dir /var/lib/reddington
```

The same with variables, for a service manager:

```sh
REDDINGTON_SERVER_CONFIG=/etc/reddington/server.json \
REDDINGTON_LISTEN_ADDRESS=0.0.0.0:7071 \
REDDINGTON_STATE_DIR=/var/lib/reddington \
reddington-server
```

Notes:

- The server speaks plain http. On the public internet put TLS in front of it (option B). On a trusted private network you may
  run without TLS: clients then need `--allow-http` (`REDDINGTON_ALLOW_HTTP`), which accepts an http `server.url` only when
  its host is loopback, a private or link-local IP address, `localhost` or a name of one label (a compose service name).
  Traffic is then unencrypted and readable by anyone on the network. Manifests, leases and results stay Ed25519-signed, so
  they cannot be changed on the way. The server needs `--allow-http` too when a project's config names such a URL.
- `reserved_ports` (flag `--reserved-ports`, variable `REDDINGTON_RESERVED_PORTS`) lists port ranges the server refuses to
  bind; it defaults to `8000-8999`. Use `none` to allow every port.
- The connection limits (`connect_ttl_seconds`, `max_pending_per_ip`, `max_pending_total`, `signature_window_seconds`) and
  the timeouts are settings too.

## Option B: behind a reverse proxy

Run the server as in option A, bound to loopback or a private address, and let a proxy terminate TLS. A minimal nginx server
block:

```nginx
server {
    listen 443 ssl;
    server_name coordinator.example.org;
    # ssl_certificate and ssl_certificate_key: yours
    location / {
        proxy_pass http://127.0.0.1:7071;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
```

Any other proxy that forwards the request path unchanged works the same way. Set `server.url` in each project's
`.reddington/config.toml` to `https://coordinator.example.org`.

## Option C: an outbound-only Cloudflare Tunnel

This needs no inbound firewall rule, static IP or certificate on the host: Cloudflare terminates TLS and `cloudflared` dials
out. It is one option, not the assumption.

1. Create the tunnel once: `cloudflared tunnel create reddington`. Keep `~/.cloudflared/<tunnel-id>.json`, the only proof of
   ownership of the tunnel.
2. Route DNS once: `cloudflared tunnel route dns reddington coordinator.example.org`.
3. Write the tunnel config with the helper. The hostname is a required setting (`--hostname` or `REDDINGTON_TUNNEL_HOSTNAME`), and
   is the upstream (`--service` or `REDDINGTON_TUNNEL_SERVICE`, default `reddington-server:7071`):

   ```sh
   go run ./scripts/deploy --write-config ~/.cloudflared/config.yml --hostname coordinator.example.org
   ```

   The file holds no secret, token or credential.
4. Start the stack with the compose file. The image is a setting of the compose file, `REDDINGTON_SERVER_IMAGE`; CI builds
   and publishes it, the host only pulls:

   ```sh
   docker compose pull
   docker compose up -d --no-deps reddington-server cloudflared
   ```

   `reddington-server` binds only to the compose network and `cloudflared` is the only service with outbound access.

## Register the project and verify

Add the project to the server config with its `compiler_id`, target hash, base commit and public key. The `compiler_id` must
match the one in `.reddington/config.toml`.

```sh
curl https://coordinator.example.org/health
```

Expect a 200 response (use the address you chose: `http://127.0.0.1:7071/health` for a loopback bind). Then run the
credential-free smoke test from `docs/smoke-test.md` against the live coordinator URL.

## Operating the server

The operator commands (`approve`, `deny`, `connections`, `contributors`, `revoke`) read the admin descriptor the running
server writes in its state directory, so they work only for a process that can read that directory. They take `--config`
and `--state-dir` (and the same variables) to find it.
