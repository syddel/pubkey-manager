# pubkey-manager

Automatically deploy SSH public keys to a fleet of Linux servers.

```
 admin (web UI / REST)            ┌──────────── server host A ───┐
        │                         │ pubkey-agent                 │
        ▼   register / fetch      │  ~alice/.ssh/authorized_keys │
 ┌───────────────┐ ◄──── HTTPS ───┤                              │
 │ pubkey-server │ ═══ WebSocket ═► "UPDATE" push                │
 │ (SQLite)      │                └──────────────────────────────┘
 └───────────────┘ ═══ … one per host …
```

* **agent** (`pubkey-agent`, single static-able Rust binary) — reads a small TOML config, registers
  itself (hostname + IP) on every boot, applies its keys, and keeps a WebSocket open to receive
  `UPDATE` pushes. It never polls. Agents only make
  *outbound* connections, so they work behind NAT/firewalls.
* **server** (`pubkey-server`) — stores hosts, public keys and *grants* (key → unix user → one host or
  all hosts), serves a web UI at `/`, a REST API, and pushes `UPDATE` to one, several or all hosts.
  Editing keys or grants only changes the database (hosts show "pending"); nothing is sent until an
  admin presses a “Push keys” button (selected hosts, one host or all) or calls `POST /api/push`.
* **The server's list is authoritative.** For every unix user the server has grants for, the agent
  makes `~/.ssh/authorized_keys` contain *exactly* the keys the server sent (plus one comment header
  line). A key that is not on the server's list does not survive the next sync — including keys added
  by hand. Revoking a grant, or removing a user's last grant, removes the key (the file is left empty).
  The first time the agent replaces a file that held other keys it saves a one-time copy as
  `~/.ssh/authorized_keys.pre-pubkey-manager`. Users the server has never mentioned are not touched.

## Network traffic: deliberately quiet

An idle system sends **nothing**. Measured with the agent and server idle for 100 seconds: 0 bytes.

| When | What happens |
|---|---|
| Agent starts (boot) | One registration + one key sync (~4 small requests, ~2 KB), then it opens the push connection |
| Admin presses **Push keys** | Server sends a tiny `UPDATE`; the agent fetches its keys and reports back |
| Server restarts / connection drops | The agent reconnects (one handshake, back-off up to 5 min while the server is down). It does **not** re-sync; press Push keys if you need to |
| Anything else | Silence: no heartbeats, no polling, no periodic re-sync, and the web UI does not auto-refresh |

Trade-offs of being this quiet:
* A host that lost power may still count as connected (and show amber, then red) until its TCP
  connection times out, because the server never probes hosts to check.
* A NAT/firewall between agent and server that silently drops idle connections will make later pushes
  vanish. On a LAN this doesn't happen. For agents across the internet set `keepalive_secs = 900` in the
  agent config (a tiny kernel TCP keepalive that also lets the agent notice and reconnect), or accept that
  such agents only update on boot.
* Optional safety net: `resync_interval_secs = 3600` makes an agent re-sync on a timer (off by default).

## Remote updates (optional)

Put an `update_command` in an agent's `config.toml` and the web UI shows **Update** for that host
(and **Update all hosts**, which starts every host that has one at once):

```toml
update_command = "apt-get update && apt-get -y upgrade && apt-get -y dist-upgrade && apt-get -y autoremove && reboot"
```

* The command exists **only** in the agent's own config; the server can trigger it but can never
  supply or change it (a compromised server cannot run arbitrary commands). It runs as root via
  `/bin/sh -c`; use non-interactive flags (`-y`). Output goes to the agent's journal.
* The dot is amber while it runs. It returns to green when the command finishes — or, if the host
  rebooted, when the agent reconnects — and turns red if the command exits non-zero, exceeds
  `update_timeout_secs` (default 7200, the whole process group is killed) or never reports back
  within 3 h. No output is shown in the UI.
* The agent's systemd unit no longer sandboxes the filesystem (`ProtectSystem` etc. were removed),
  otherwise the update could not write to `/usr`, `/var`, … Reinstall the unit when upgrading.

## Host status dot

| Dot | Meaning |
|---|---|
| 🟢 green | The last push (or the start-up sync, if never pushed) was received and applied for every user |
| 🔴 red | The agent reported a failure (e.g. unknown unix user — hover for the message), **or** it did not answer the last push within 30 s |
| ⚪ grey | Offline: the agent has no open connection (a push cannot reach it), or it is connected but has applied nothing yet |
| 🟠 amber | Transient: a push was sent and the reply has not arrived yet, **or** the host is running its update command (hover: “Update in progress”; stays amber while the host reboots) |

Hover over a dot for the exact reason. The page refreshes once right after a push and once 4 s later;
otherwise use **Refresh**.

## Build

```bash
cargo build --release                      # target/release/{pubkey-server,pubkey-agent}
# fully static agent to copy onto any distro:
rustup target add x86_64-unknown-linux-musl
cargo build --release -p pubkey-agent --target x86_64-unknown-linux-musl
```

## Run the server

```bash
export PKM_ADMIN_TOKEN=$(openssl rand -hex 24)    # admin API / UI login
export PKM_ENROLL_TOKEN=$(openssl rand -hex 24)   # given to agents for first registration
PKM_LISTEN=127.0.0.1:8080 ./pubkey-server
```

### Encryption (TLS), including self-signed certificates on a LAN

The server can terminate TLS itself, so no proxy or public CA is needed. Everything — admin UI/API,
agent registration, key downloads and the WebSocket push channel (`wss://`) — then runs encrypted.

```bash
# 1. Make a self-signed cert. --san = every DNS name / IP agents will use to reach the server.
pubkey-server gen-cert --san keys.lan --san 192.168.1.10 --out /etc/pubkey-server/tls
#    prints the certificate's SHA-256 fingerprint and ready-to-paste agent config

# 2. Start the server with it
PKM_TLS_CERT=/etc/pubkey-server/tls/server.crt PKM_TLS_KEY=/etc/pubkey-server/tls/server.key \
  PKM_LISTEN=0.0.0.0:8443 ./pubkey-server
```

Then tell each agent how to recognise the server — pick **one** in `/etc/pubkey-agent/config.toml`:

| Option | Meaning |
|---|---|
| `ca_file = "/etc/pubkey-agent/server.crt"` | Copy `server.crt` to the host. The agent trusts **only** this certificate (not the public CAs). Normal validation applies: the name/IP in `server_url` must be in the cert's SANs and the cert must be in date. Also works with a private CA's certificate. |
| `server_cert_sha256 = "2df8…b92a"` | Pin the exact certificate by fingerprint; no file to distribute. Hostname and expiry aren't checked (the pin *is* the identity), but the TLS handshake signature still is. Takes precedence over `ca_file`. |
| *(neither)* | Public CA roots — for a real certificate (Let's Encrypt, corporate CA) or a TLS proxy. |

Open the UI in a browser by trusting `server.crt` (or accept the warning once). With `curl` use
`--cacert server.crt`. A wrong pin, an unknown self-signed certificate or a name not in the SANs are
all **refused** with a specific error in the agent log. The agent warns loudly if `server_url` is
plain `http://`, and the server warns if started without TLS.

To rotate the certificate: generate a new one, restart the server, and update `ca_file` /
`server_cert_sha256` on agents. Use a pin or `ca_file` that includes both old and new during rollout if
you need zero downtime (`ca_file` may contain several PEM certificates).

Alternatively, run plain HTTP on localhost behind a TLS reverse proxy (Caddy/nginx; allow WebSocket
upgrades on `/agent/v1/ws`, set `PKM_TRUST_PROXY=1`). See `deploy/pubkey-server.service`.

## Install an agent

```bash
install -m 755 pubkey-agent /usr/local/bin/
install -d -m 700 /etc/pubkey-agent
install -m 600 deploy/agent-config.example.toml /etc/pubkey-agent/config.toml   # edit it
install -m 644 deploy/pubkey-agent.service /etc/systemd/system/
systemctl enable --now pubkey-agent
```

`pubkey-agent --once` registers, syncs once and exits (handy for provisioning scripts / cloud-init).

## Use it

Open the server URL, paste the admin token, then add keys, grant them (e.g. key *alice* → user
`root` on host *web-1*, or on *all hosts*) and watch hosts turn "in sync". Same via REST
(`Authorization: Bearer $PKM_ADMIN_TOKEN` (or `X-Admin-Token: $PKM_ADMIN_TOKEN`)):

| Method & path | Purpose |
|---|---|
| `GET /api/hosts`, `DELETE /api/hosts/{id}` | list (online, last seen, sync status, per-user results) / remove one |
| `DELETE /api/hosts` | remove **all** hosts and their host-specific grants (keys and "all hosts" grants stay; running agents re-register by themselves) |
| `GET /api/hosts/{id}/desired` | preview what a host will receive |
| `GET/POST /api/keys`, `PUT /api/keys/{id}`, `DELETE /api/keys/{id}` | `{"name","public_key"}`; `PUT` takes either or both fields. Editing a key changes it for every grant that uses it; hosts show "pending" until pushed |
| `GET/POST /api/grants`, `DELETE /api/grants/{id}` | `{"key_id","unix_user","host_id"?}` (omit `host_id` = all hosts) |
| `POST /api/update` | `{"host_ids":[1,2]}` or `{}` for all — run each host's own `update_command`; returns `{"started":n,"skipped":[hostnames]}` |
| `POST /api/push` | `{"host_ids":[1,2]}` or `{}` for all — send an UPDATE now |

## Security model

* Per-host tokens (stored hashed on the server) are issued at registration; the shared enroll token
  is only the bootstrap secret. Rotate it freely — registered agents are unaffected.
* Keys are strictly validated on server *and* agent: bare `type base64 [comment]` only, so grants can
  never inject `command=` or other `authorized_keys` options.
* The agent runs as root, so it refuses symlinked `~/.ssh` / `authorized_keys`, writes through an
  exclusive temp file + atomic rename, and forces `0600` and correct ownership.
* `allow_users` / `deny_users` in the agent config cap what a compromised server could do (e.g. deny
  `root`). The server is still a high-value target: protect the admin token and put it behind TLS.
* Transport: with TLS enabled, tokens and keys are encrypted and the agent authenticates the server
  (CA file or fingerprint pin), so a LAN attacker can't impersonate it or sniff the admin token.
* Known limits: a user racing the agent could swap `~/.ssh` for a symlink between the check and the
  write (mitigated, not eliminated); users are resolved through `getent`, so they must be resolvable
  on the host; the web UI is single-admin-token (no per-user accounts/audit log yet).

## Development

`cargo test` (key validation, authorized_keys replacement, file-permission and symlink handling).
Layout: `common/` protocol + validation, `server/`, `agent/`.
