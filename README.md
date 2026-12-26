# pubkey-manager

Deploy SSH public keys, and manage users, packages and services on a fleet of Linux servers. Includes a simple dashboard to monitor servers.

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
  pushes. It never polls; it sends resource metrics at an interval you choose (`metrics_interval`).
  Agents only make *outbound* connections, so they work behind NAT/firewalls.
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

## Network traffic

Key distribution itself is quiet: no polling, heartbeats or periodic re-sync. The only recurring traffic
is the **metrics** feed for the dashboard (one small JSON message every `metrics_interval`, default
`1m`, over the already-open WebSocket). Set `metrics_interval = "off"` in an agent's config for a
completely silent idle network (the dashboard then has no data for that host). The sections below
describe the traffic without metrics.

| When | What happens |
|---|---|
| Agent starts (boot) | One registration + one key sync (~4 small requests, ~2 KB), then it opens the push connection and sends a `hello` with its current hostname and IPs |
| Admin presses **Push keys** | Server sends a tiny `UPDATE`; the agent fetches its keys and reports back |
| Server restarts / connection drops | The agent reconnects (one handshake, back-off up to 5 min while the server is down). It does **not** re-sync; press Push keys if you need to |
| Every `metrics_interval` (default 1 m) | The agent pushes a resource sample (and a new `hello` if its IPs changed). The server never polls the agents |
| Anything else | Silence: no periodic re-sync |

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
  `/bin/sh -c`; use non-interactive flags (`-y`). Its output (stdout and stderr, in order) is sent
  to the server when it finishes - see `update_log_keep` below.
* The dot is amber while it runs. It returns to green when the command finishes — or, if the host
  rebooted, when the agent reconnects — and turns red if the command exits non-zero, exceeds
  `update_timeout_secs` (default 7200, the whole process group is killed) or never reports back
  within 3 h.
* **Update output.** `update_log_keep` (default 10, at most 50, `0` = keep nothing) in the agent's
  `config.toml` says how many runs' output the server keeps for that host; older runs are deleted.
  View it under **Manage > Update output** (or "Update output…" in a host's ⋯ menu), admins only.
  The agent collects the output in a 0600 file next to its state file, so output of an update that
  ends in a reboot is still delivered after the host is back. Each run is cut to its last 1 MB.
  The output is stored on the server, so do not make the command print secrets. With
  `update_log_keep = 0` the output stays in the agent's journal only. Removing a host deletes its
  stored output.
* **Agent restarts during an update.** The unit uses `KillMode=process`, so stopping, restarting
  or crashing the agent no longer kills a running update (killing e.g. `pacman` half way leaves
  `/var/lib/pacman/db.lck` and a half-upgraded system). The restarted agent finds the command
  again, keeps enforcing its original timeout, and reports its real result and output when it
  ends; the dot stays amber meanwhile. This needs the new unit file (reinstall it with
  `install-agent.sh`); with an old unit an agent restart still kills the command and the status
  is "the agent restarted while the update command was running".
* The agent's systemd unit no longer sandboxes the filesystem (`ProtectSystem` etc. were removed),
  otherwise the update could not write to `/usr`, `/var`, … Reinstall the unit when upgrading.

## Dashboard, packages, services and users

All of these are **off unless the agent's own `config.toml` allows them**, so a compromised server
cannot switch a feature on for a host (the host table, Manage tab and API report which are enabled).

```toml
metrics_interval = "1m"        # 10s, 30s, 1m, 5m, 1h, 5h, 1d ... or "off". Default 1m
allow_packages = true          # install / remove / list packages (apt, dnf, yum, pacman, zypper, apk)
allow_services = true          # start / stop / restart / reload / enable / disable / list systemd services
allow_user_management = true   # list / add / remove / disable / enable local users
```

* **Dashboard** — CPU, RAM, disk space, disk I/O, network I/O and load for every host, with history
  (1 h – 30 d, kept for `PKM_METRICS_RETENTION_DAYS`, default 30). Agents push a sample every
  `metrics_interval`; samples come from `/proc` (no extra software on the hosts).
* **Manage** tab — pick a host (or the hosts ticked on the Hosts tab for install/remove/start/stop/add-user
  actions) and use the sub-tabs:
  * *Packages*: list what is installed, install or remove (optionally purge). Package manager is
    detected automatically (Arch `pacman`, Debian/Ubuntu/Raspberry Pi OS `apt`, Fedora/RHEL family
    `dnf`/`yum`, openSUSE `zypper`, Alpine `apk`). Removing sudo, openssh, systemd, the C library,
    the package manager itself and similar is always refused.
  * *Services*: list units with state, start/stop/restart/enable/disable/status. `sshd`, networking, D-Bus,
    logind and `pubkey-agent` itself cannot be stopped, restarted or disabled remotely.
  * *Users*: list accounts, add (shell, groups, home), disable/enable (account expiry: blocks every
    login including SSH keys, and ends active sessions), remove (optionally with the home directory).
    root and system accounts (uid < 1000) are never touched; `allow_users`/`deny_users` apply.
  * *History*: every job with its result and full output.
* Everything runs through **typed, validated operations** — the server cannot send a shell command. Names
  are checked on the server and again on the agent, programs are executed without a shell, and each job
  has a time limit and its output is stored (and shown in the UI). Extra local guards:
  `protected_services`, `service_allowlist`, `protected_packages` in the agent config.
* Hosts offline when you press the button fail immediately ("the host is offline"); nothing is queued.

## Admin accounts and audit log

Besides the break-glass `PKM_ADMIN_TOKEN` (type it into the *password* box with the username left blank),
the server supports named accounts with passwords (argon2id) and two roles:

| Role | Can |
|---|---|
| `admin` | everything, including accounts and the audit log |
| `viewer` | read-only: hosts, dashboard, keys, grants, and the listings (packages/services/users) it requests itself; no changes |

Create the first account from the **Accounts** tab after signing in with the admin token (or
`POST /api/admins`). Sessions last 12 hours and are stored server-side; five wrong passwords lock a
username (from that address) for 5 minutes. The **Audit log** records sign-ins and every change (keys, grants, pushes,
updates, jobs, host and account changes) with who did it.

## Host status dot

| Dot | Meaning |
|---|---|
| 🟢 green | The last push (or the start-up sync, if never pushed) was received and applied for every user |
| 🔴 red | The agent reported a failure (e.g. unknown unix user — hover for the message), **or** it did not answer the last push within 30 s |
| ⚪ grey | Offline: the agent has no open connection (a push cannot reach it), or it is connected but has applied nothing yet |
| 🟠 amber | Transient: a push was sent and the reply has not arrived yet, **or** the host is running its update command (hover: “Update in progress”; stays amber while the host reboots) |

Hover over a dot for the exact reason.

### Live updates

The web page updates itself: the server pushes a tiny "something changed" event to every open
tab (Server-Sent Events, `GET /api/events`) whenever an agent connects, disconnects, registers,
reports, finishes an update or sends metrics, and whenever keys, grants or hosts are changed. The
page then reloads only what it needs, so a rebooted host turns grey and green again, and its
IP, Seen and State columns follow, without pressing **Refresh**. The small dot beside your name is
green while the live stream is connected (if it is grey, use **Refresh**). The Dashboard updates
the same way (choose *manually* in its Update box to stop that).

**Faster offline detection:** an agent that reports metrics and then falls silent (power loss,
cable pulled, frozen machine) is dropped after three missed samples plus 10 s, at least 30 s — so
its dot turns grey within about 30 s–4 min instead of waiting for TCP to give up. Agents with
`metrics_interval = "off"` cannot be judged this way.

Behind Apache, `/api/events` needs `flushpackets=on` and a long timeout; see
`deploy/apache-pubkey.conf`. (nginx: `proxy_buffering off; proxy_read_timeout 1d;` for that path.)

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

Open the server URL, sign in (blank username + the admin token, or a named account), then add keys, grant them (e.g. key *alice* → user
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
| `POST /api/push` | `{"host_ids":[1,2]}` or `{}` for all — push the keys now |
| `POST /api/login` | `{"username","password"}` → `{"token",...}`; send the token as `X-Admin-Token` / Bearer. `GET /api/me`, `POST /api/logout`, `POST /api/me/password` |
| `GET/POST /api/admins`, `PUT/DELETE /api/admins/{id}` | accounts (admin only): `{"username","password","role"}`; `PUT` takes `password`, `role`, `disabled` |
| `GET /api/audit?limit=` | audit log (admin only) |
| `POST /api/jobs` | `{"host_ids":[1],"op":{"op":"pkg_install","names":["htop"]}}` — also `pkg_remove`, `pkg_list`, `service_action`, `service_list`, `user_list`, `user_add`, `user_remove`, `user_disable`, `user_enable`; returns job ids. `GET /api/jobs?host_id=&limit=`, `GET /api/jobs/{id}` (with output) |
| `GET /api/metrics/latest`, `GET /api/hosts/{id}/metrics?range=1h\|6h\|24h\|7d\|30d` | dashboard data |

## Security model

* Per-host tokens (stored hashed on the server) are issued at registration; the shared enroll token
  is only the bootstrap secret. Rotate it freely — registered agents are unaffected.
* Keys are strictly validated on server *and* agent: bare `type base64 [comment]` only, so grants can
  never inject `command=` or other `authorized_keys` options.
* The agent runs as root, so every file operation in a user's home goes through directory file
  descriptors opened with `O_NOFOLLOW`: a symlinked home, `~/.ssh` or `authorized_keys` is refused
  and cannot be swapped in mid-write. The file is written via an exclusive temp file and an atomic
  rename, with `0600` and the user's ownership.
* The agent enforces its own policy whatever the server says: root (uid 0) is refused unless
  `allow_root = true`; `allow_users` / `deny_users` limit who can be managed; new accounts cannot join
  `sudo`, `wheel`, `docker`, `adm`, `disk` ... unless `allow_privileged_groups = true`; a plain
  `http://` `server_url` is refused unless `allow_insecure_http = true`. Packages such as sudo, openssh
  and systemd cannot be removed (also under other spellings such as `sudo:amd64`, and an `apt` trailing
  `-` is rejected), and service targets (`reboot.target`...) and sshd's socket cannot be controlled.
  The server is still a high-value target: protect the admin token and put it behind TLS.
* Guessing: every 401 from one client address counts; 20 in 5 minutes block that address from the API
  and enrolment for the rest of the window. Failed logins are also counted per username *and* address
  (5 -> locked 5 min), only a few password hashes run at once, and bodies are size-limited. Use long
  random secrets (`openssl rand -hex 24`); the server warns about ones under 32 characters.
* Hosts: agent routes are authenticated before their request body is read; a host that is currently
  connected cannot be re-enrolled with the shared enrolment token (remove it in the UI first), and
  every enrolment is written to the audit log.
* Web page: served with a nonce-based Content-Security-Policy, `X-Frame-Options: DENY`, `nosniff`,
  `Referrer-Policy: no-referrer` and `Cache-Control: no-store` (API); the page builds all content as
  text, never HTML. Behind Apache also send HSTS (see `deploy/apache-pubkey.conf`). The audit log is
  kept `PKM_AUDIT_RETENTION_DAYS` (default 365) and finished jobs `PKM_JOBS_RETENTION_DAYS` (90).
* The audit log's *From* column records the client address of every action. Behind a reverse proxy it
  shows the proxy's own address unless `PKM_TRUST_PROXY=1` is set in `/etc/pubkey-server/env`.
* With `PKM_TRUST_PROXY=1` the server trusts the **last** `X-Forwarded-For` entry (the one a single
  proxy appended), so put exactly one proxy in front and firewall the server's own port.
* Viewers see the dashboard, hosts, keys and grants, and only the jobs they started themselves.
* The agent's state file (host token) is created `0600` and its directory `0700`.
* Transport: with TLS enabled, tokens and keys are encrypted and the agent authenticates the server
  (CA file or fingerprint pin), so a LAN attacker can't impersonate it or sniff the admin token.
* The management features (packages, services, users, update command) make the server a root-level
  control plane for every host that enables them: anyone who controls the server or an admin
  account can change those hosts. Enable them only where you want that, keep admin accounts few,
  prefer `viewer` for read-only needs, and keep the server behind TLS. Each agent decides locally
  what it allows; operations are typed and validated, never shell strings.
* Known limits: users are resolved through `getent`, so they must be resolvable on the host; the
  server cannot be made less powerful than the features you enable on the agents (see above).

## Development

`cargo test` (key validation, authorized_keys replacement, file-permission and symlink handling, job
validation, package/service/user logic, metrics parsing, accounts).
Layout: `common/` protocol + validation, `server/`, `agent/`.
