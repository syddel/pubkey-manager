//! pubkey-agent: runs on every managed Linux server.
//!
//! On start it registers with the central server, applies the SSH keys the
//! server says this host should have, then keeps a WebSocket open so the
//! server can push `UPDATE` notifications. A periodic re-sync is the safety net
//! for missed notifications.

mod authkeys;
mod exec;
mod jobs;
mod metrics;
mod pkg;
mod services;
mod tls;
mod update;
mod users;

use futures_util::{SinkExt, StreamExt};
use pubkey_common::*;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::SocketAddr,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio_tungstenite::{
    client_async_tls_with_config, Connector,
    tungstenite::{client::IntoClientRequest, Error as WsError, Message},
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

macro_rules! log {
    ($($a:tt)*) => { eprintln!($($a)*) };
}

#[derive(Deserialize)]
struct Config {
    /// Base URL of the central server, e.g. https://keys.example.com
    server_url: String,
    /// Shared enrollment secret (only used for first registration).
    enroll_token: Option<String>,
    #[serde(default = "default_state")]
    state_file: PathBuf,
    /// Optional periodic full re-sync. 0 (default) = never: the agent syncs only when it
    /// starts (boot) and when the server pushes an UPDATE, so an idle network stays silent.
    #[serde(default)]
    resync_interval_secs: u64,
    /// Optional TCP keepalive on the push connection, in seconds. 0 (default) = none, so
    /// an idle agent sends no packets at all. Set e.g. 900 if the agent is behind a NAT /
    /// firewall that silently drops idle connections (pushes would otherwise be lost
    /// until the agent restarts).
    #[serde(default)]
    keepalive_secs: u64,
    /// Local policy: if non-empty, only these users may ever be managed.
    #[serde(default)]
    allow_users: Vec<String>,
    /// Local policy: these users are never touched, whatever the server says.
    #[serde(default)]
    deny_users: Vec<String>,
    /// PEM file with the CA (or the self-signed server certificate itself) to
    /// trust *instead of* the public CA roots.
    ca_file: Option<PathBuf>,
    /// Alternative to `ca_file`: pin the server certificate by SHA-256 fingerprint
    /// (as printed by `pubkey-server gen-cert`). Takes precedence over `ca_file`.
    server_cert_sha256: Option<String>,
    /// Shell command run (as root, via /bin/sh -c) when "Update" is pressed in the web UI,
    /// e.g. "apt-get update && apt-get -y upgrade && reboot". Use non-interactive flags (-y).
    /// It always comes from this file; the server cannot supply a command. Unset = disabled.
    update_command: Option<String>,
    /// How many update runs' output the server keeps for this host (shown in the web UI under
    /// Manage > Update output). The last N runs are kept, older ones are deleted. 0 = keep none:
    /// the output then only goes to this agent's log (the journal). Default 10, at most 50.
    #[serde(default = "default_update_log_keep")]
    update_log_keep: u32,
    /// Kill the update command if it runs longer than this (default 2 hours).
    #[serde(default = "default_update_timeout")]
    update_timeout_secs: u64,
    /// How often to send resource metrics (CPU, memory, disk and network I/O) to the server for the
    /// dashboard: e.g. "10s", "30s", "1m", "5m", "1h", "5h", "1d". "off" disables. Default 1m.
    #[serde(default = "default_metrics_interval")]
    metrics_interval: String,
    /// Let the web UI install / remove / list packages on this host (off unless set).
    #[serde(default)]
    allow_packages: bool,
    /// Let the web UI start / stop / restart / enable / disable / list systemd services.
    #[serde(default)]
    allow_services: bool,
    /// Let the web UI list, add, remove, disable and enable local user accounts.
    #[serde(default)]
    allow_user_management: bool,
    /// Let the server create user accounts that join groups giving administrative power (sudo,
    /// wheel, docker, adm, disk, ...). Off by default: those groups are root by another name.
    #[serde(default)]
    allow_privileged_groups: bool,
    /// Let the server install SSH keys for root (uid 0). Off by default.
    #[serde(default)]
    allow_root: bool,
    /// Permit a plain http:// server_url (testing only: tokens and keys then travel unencrypted).
    #[serde(default)]
    allow_insecure_http: bool,
    /// Extra services that may never be stopped, restarted or disabled remotely (sshd, networking,
    /// the agent itself and similar are always protected).
    #[serde(default)]
    protected_services: Vec<String>,
    /// If non-empty, only these services can be managed.
    #[serde(default)]
    service_allowlist: Vec<String>,
    /// Extra packages that may never be removed remotely (sudo, openssh, systemd... always are).
    #[serde(default)]
    protected_packages: Vec<String>,
    #[serde(skip)]
    metrics_secs: u64,
    #[serde(skip)]
    policy: Arc<jobs::Policy>,
    #[serde(skip)]
    tls: Option<Arc<rustls::ClientConfig>>,
}
fn default_update_log_keep() -> u32 {
    10
}
fn default_metrics_interval() -> String {
    "1m".into()
}

/// "10s", "5m", "1h", "1d" or plain seconds; "off"/"0"/"none" = 0 (disabled).
fn parse_interval(s: &str) -> Result<u64, String> {
    let t = s.trim().to_lowercase();
    if t.is_empty() || ["off", "none", "no", "false", "0"].contains(&t.as_str()) {
        return Ok(0);
    }
    let (num, mult) = match t.chars().last() {
        Some('s') => (&t[..t.len() - 1], 1),
        Some('m') => (&t[..t.len() - 1], 60),
        Some('h') => (&t[..t.len() - 1], 3600),
        Some('d') => (&t[..t.len() - 1], 86400),
        _ => (t.as_str(), 1),
    };
    let n: u64 = num.trim().parse().map_err(|_| format!("invalid interval '{s}' (use e.g. 30s, 5m, 1h or off)"))?;
    let secs = n * mult;
    if !(1..=7 * 86400).contains(&secs) {
        return Err(format!("interval '{s}' out of range (1s to 7d)"));
    }
    Ok(secs)
}

fn os_name() -> String {
    fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=").map(|v| v.trim_matches('"').to_string())))
        .unwrap_or_default()
}

fn capabilities(cfg: &Config) -> Capabilities {
    Capabilities {
        packages: cfg.policy.packages.map(String::from),
        services: cfg.policy.services,
        users: cfg.policy.users,
        metrics_secs: cfg.metrics_secs,
        os: os_name(),
        update_keep: if cfg.update_command.as_deref().map_or(false, |c| !c.trim().is_empty()) { cfg.update_log_keep.min(50) } else { 0 },
    }
}

fn build_policy(cfg: &Config) -> jobs::Policy {
    let packages = if cfg.allow_packages {
        let m = pkg::detect();
        if m.is_none() {
            log!("WARNING: allow_packages is set but no supported package manager (apt, dnf, yum, pacman, zypper, apk) was found");
        }
        m
    } else {
        None
    };
    jobs::Policy {
        packages,
        services: cfg.allow_services,
        users: cfg.allow_user_management,
        allow_users: cfg.allow_users.clone(),
        deny_users: cfg.deny_users.clone(),
        allow_privileged_groups: cfg.allow_privileged_groups,
        protected_services: cfg.protected_services.clone(),
        service_allowlist: cfg.service_allowlist.clone(),
        protected_packages: cfg.protected_packages.clone(),
    }
}

fn default_update_timeout() -> u64 {
    7200
}
fn default_state() -> PathBuf {
    "/var/lib/pubkey-agent/state.json".into()
}

impl Config {
    fn permitted(&self, user: &str) -> bool {
        !self.deny_users.iter().any(|u| u == user)
            && (self.allow_users.is_empty() || self.allow_users.iter().any(|u| u == user))
    }
    fn url(&self, path: &str) -> String {
        format!("{}{}", self.server_url.trim_end_matches('/'), path)
    }
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    token: Option<String>,
    host_id: Option<i64>,
    /// Fallback identity if the machine has no /etc/machine-id.
    generated_id: Option<String>,
    /// Users the server has granted keys to. If the server later stops mentioning one,
    /// their authorized_keys is emptied rather than left with stale keys.
    #[serde(default)]
    managed_users: BTreeSet<String>,
}

impl State {
    fn load(p: &Path) -> Self {
        fs::read_to_string(p).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }
    fn save(&self, p: &Path) {
        let r = (|| -> std::io::Result<()> {
            if let Some(dir) = p.parent() {
                fs::create_dir_all(dir)?;
            }
            let tmp = p.with_extension("tmp");
            let _ = fs::remove_file(&tmp);
            // Created 0600 from the start: it holds this host's token, so there must be no moment
            // when other users could read it.
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
                f.write_all(&serde_json::to_vec_pretty(self).unwrap())?;
            }
            fs::rename(&tmp, p)
        })();
        if let Err(e) = r {
            log!("warning: cannot save state to {}: {e}", p.display());
        }
    }
}

// ----------------------------------------------------------------- identity

fn machine_id(state: &mut State) -> String {
    for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(s) = fs::read_to_string(p) {
            if !s.trim().is_empty() {
                return s.trim().to_string();
            }
        }
    }
    state
        .generated_id
        .get_or_insert_with(|| {
            let seed = format!("{:?}{}", std::time::SystemTime::now(), std::process::id());
            sha256_hex(&seed)[..32].to_string()
        })
        .clone()
}

fn hostname() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "unknown".into())
}

/// Is this an address worth showing? Not loopback, link-local (fe80::/10, 169.254/16), multicast
/// or unspecified.
fn usable_ip(ip: &std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(a) => !(a.is_loopback() || a.is_link_local() || a.is_multicast() || a.is_unspecified() || a.is_broadcast()),
        IpAddr::V6(a) => !(a.is_loopback() || a.is_multicast() || a.is_unspecified() || (a.segments()[0] & 0xffc0) == 0xfe80),
    }
}

/// Addresses of all network interfaces that are up, read straight from the kernel (getifaddrs).
/// This replaces `hostname -I`, whose flags differ between distributions: the Arch Linux
/// `hostname` (inetutils) does not list all addresses the way Debian, Ubuntu and Fedora's does.
fn interface_ips() -> Vec<String> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let mut out: Vec<String> = vec![];
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return out;
    }
    let mut cur = list;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null() || (ifa.ifa_flags & libc::IFF_UP as u32) == 0 {
            continue;
        }
        let ip = match unsafe { (*ifa.ifa_addr).sa_family } as i32 {
            libc::AF_INET => {
                let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                std::net::IpAddr::V4(Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)))
            }
            libc::AF_INET6 => {
                let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                std::net::IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.s6_addr))
            }
            _ => continue,
        };
        if usable_ip(&ip) && !out.contains(&ip.to_string()) {
            out.push(ip.to_string());
        }
    }
    unsafe { libc::freeifaddrs(list) };
    out
}

/// Best-effort list of this host's IPs: the address used to reach the server
/// (no packets are sent) first, then every other usable interface address.
fn local_ips(server_url: &str) -> Vec<String> {
    use std::net::{ToSocketAddrs, UdpSocket};
    let mut ips = vec![];
    let (scheme_port, rest) = if let Some(r) = server_url.strip_prefix("https://") { (443, r) } else { (80, server_url.strip_prefix("http://").unwrap_or(server_url)) };
    let authority = rest.split('/').next().unwrap_or("");
    let hostport = if authority.rsplit_once(':').map_or(false, |(_, p)| p.parse::<u16>().is_ok()) { authority.to_string() } else { format!("{authority}:{scheme_port}") };
    if let Some(addr) = hostport.to_socket_addrs().ok().and_then(|mut a| a.next()) {
        let bind = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        if let Some(ip) = UdpSocket::bind(bind).and_then(|s| s.connect(addr).map(|_| s)).and_then(|s| s.local_addr()).ok().map(|a| a.ip().to_string()) {
            ips.push(ip);
        }
    }
    for ip in interface_ips() {
        if !ips.iter().any(|i| *i == ip) {
            ips.push(ip);
        }
    }
    ips
}

// ------------------------------------------------------------- server calls

async fn register(cfg: &Config, http: &reqwest::Client, state: &mut State) -> Result<(), String> {
    for _ in 0..2 {
        let req = RegisterRequest {
            enroll_token: cfg.enroll_token.clone(),
            machine_id: machine_id(state),
            hostname: hostname(),
            ips: local_ips(&cfg.server_url),
            agent_version: VERSION.into(),
            can_update: cfg.update_command.as_deref().map_or(false, |c| !c.trim().is_empty()),
            caps: capabilities(cfg),
        };
        let mut rb = http.post(cfg.url("/agent/v1/register")).json(&req);
        if let Some(t) = &state.token {
            rb = rb.bearer_auth(t);
        }
        let resp = rb.send().await.map_err(|e| format!("register: {}", chain(&e)))?;
        match resp.status() {
            s if s.is_success() => {
                let r: RegisterResponse = resp.json().await.map_err(|e| format!("register: {e}"))?;
                if r.token.is_some() {
                    state.token = r.token;
                }
                state.host_id = Some(r.host_id);
                state.save(&cfg.state_file);
                log!("registered as host #{}", r.host_id);
                return Ok(());
            }
            reqwest::StatusCode::UNAUTHORIZED if state.token.is_some() => {
                log!("stored token rejected; re-enrolling");
                state.token = None; // retry once with the enrollment token
            }
            s => return Err(format!("register: server answered {s}: {}", resp.text().await.unwrap_or_default())),
        }
    }
    Err("register: unauthorized".into())
}

fn apply_all(cfg: &Config, state: &mut State, desired: &DesiredState) -> Vec<UserResult> {
    let mut users: BTreeSet<String> = desired.users.keys().cloned().collect();
    users.extend(state.managed_users.iter().cloned());
    let mut results = vec![];
    for user in users {
        let keys = desired.users.get(&user).cloned().unwrap_or_default();
        let outcome = (|| -> Result<String, String> {
            validate_unix_user(&user)?;
            if !cfg.permitted(&user) {
                return Err("blocked by local agent policy (allow_users/deny_users)".into());
            }
            for k in &keys {
                validate_public_key(k).map_err(|e| format!("server sent an invalid key: {e}"))?;
            }
            let info = authkeys::lookup_user(&user)?;
            if info.uid == 0 && !cfg.allow_root {
                return Err("uid 0 (root) is refused unless this agent's config.toml sets allow_root = true".into());
            }
            authkeys::apply_user(&info, &keys)
        })();
        match &outcome {
            Ok(_) if keys.is_empty() => {
                state.managed_users.remove(&user);
            }
            Ok(_) => {
                state.managed_users.insert(user.clone());
            }
            Err(_) => {}
        }
        let (ok, message) = match outcome {
            Ok(m) => (true, m),
            Err(m) => (false, m),
        };
        log!("{user}: {} {message}", if ok { "ok" } else { "FAILED" });
        results.push(UserResult { user, ok, message });
    }
    results
}

async fn sync(cfg: &Config, http: &reqwest::Client, state: &mut State) -> Result<(), String> {
    let token = state.token.clone().ok_or("not registered")?;
    let resp = http.get(cfg.url("/agent/v1/desired")).bearer_auth(&token).send().await.map_err(|e| format!("fetch: {}", chain(&e)))?;
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        state.token = None;
        return Err("token rejected by server".into());
    }
    let desired: DesiredState = resp.error_for_status().map_err(|e| format!("fetch: {e}"))?.json().await.map_err(|e| format!("fetch: {e}"))?;
    log!("applying revision {}", desired.revision);
    let results = apply_all(cfg, state, &desired);
    state.save(&cfg.state_file);
    let report = SyncReport { revision: desired.revision, results };
    http.post(cfg.url("/agent/v1/report")).bearer_auth(&token).json(&report).send().await.and_then(|r| r.error_for_status()).map_err(|e| format!("report: {e}"))?;
    Ok(())
}

async fn post_update_result(url: String, http: reqwest::Client, token: String, ok: bool, detail: String, output: Option<String>) -> Result<(), String> {
    http.post(url).bearer_auth(token).json(&UpdateResult { ok, detail, output }).send().await.and_then(|r| r.error_for_status()).map(|_| ()).map_err(|e| format!("update result: {}", chain(&e)))
}

/// Report the outcome of an update that was started before this process (re)started.
async fn report_pending_update(cfg: &Config, http: &reqwest::Client, state: &State) -> Result<(), String> {
    let marker = update::marker_path(&cfg.state_file);
    // An update command that outlived the previous agent process (see KillMode=process in the
    // unit): keep watching it, and report its real result when it ends.
    if update::orphan_running(&marker) {
        let Some(token) = state.token.clone() else { return Ok(()) };
        let (url, http, keep) = (cfg.url("/agent/v1/update-result"), http.clone(), capabilities(cfg).update_keep > 0);
        tokio::spawn(async move {
            if let Some((ok, detail)) = update::adopt(marker.clone(), keep).await {
                let output = if keep { update::read_output(&marker) } else { None };
                match post_update_result(url, http, token, ok, detail, output).await {
                    Ok(()) => update::clear(&marker),
                    Err(e) => log!("{e} (will be retried at next start)"),
                }
            }
        });
        return Ok(());
    }
    let (Some((ok, detail)), Some(token)) = (update::pending(&marker), state.token.clone()) else { return Ok(()) };
    let output = if capabilities(cfg).update_keep > 0 { update::read_output(&marker) } else { None };
    post_update_result(cfg.url("/agent/v1/update-result"), http.clone(), token, ok, detail, output).await?;
    update::clear(&marker);
    Ok(())
}

/// Run `attempt` against every address, starting a new one every `stagger` (RFC 8305
/// "Happy Eyeballs"), and return the first that succeeds. A dead address (typically an
/// unreachable IPv6 one) therefore costs `stagger`, not the ~2 minute kernel TCP timeout
/// that trying addresses strictly one after another would.
async fn race<T, F, Fut>(addrs: Vec<SocketAddr>, stagger: Duration, attempt: F) -> Result<(T, SocketAddr), String>
where
    F: Fn(SocketAddr) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = std::io::Result<T>> + Send + 'static,
    T: Send + 'static,
{
    let mut set = tokio::task::JoinSet::new();
    for (i, a) in addrs.into_iter().enumerate() {
        let f = attempt.clone();
        set.spawn(async move {
            tokio::time::sleep(stagger * i as u32).await;
            (a, f(a).await)
        });
    }
    let mut errors = vec![];
    while let Some(r) = set.join_next().await {
        if let Ok((addr, res)) = r {
            match res {
                Ok(t) => {
                    set.abort_all();
                    return Ok((t, addr));
                }
                Err(e) => errors.push(format!("{addr}: {e}")),
            }
        }
    }
    Err(if errors.is_empty() { "no addresses".into() } else { errors.join("; ") })
}

/// Resolve `host`, alternate IPv6/IPv4 addresses, and connect to whichever answers first.
async fn connect_tcp(host: &str, port: u16) -> Result<tokio::net::TcpStream, String> {
    let started = std::time::Instant::now();
    let found: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await.map_err(|e| format!("resolving {host}: {e}"))?.collect();
    let (mut v6, mut v4): (Vec<_>, Vec<_>) = found.iter().copied().partition(|a| a.is_ipv6());
    let first_is_v6 = found.first().map_or(false, |a| a.is_ipv6());
    let mut addrs = vec![];
    while !v6.is_empty() || !v4.is_empty() {
        let order: [&mut Vec<SocketAddr>; 2] = if first_is_v6 == (addrs.len() % 2 == 0) { [&mut v6, &mut v4] } else { [&mut v4, &mut v6] };
        let pick = order.into_iter().find(|v| !v.is_empty()).unwrap();
        addrs.push(pick.remove(0));
    }
    let list = addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ");
    let result = race(addrs, Duration::from_millis(300), |a| async move {
        tokio::time::timeout(Duration::from_secs(20), tokio::net::TcpStream::connect(a))
            .await
            .unwrap_or_else(|_| Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out")))
    })
    .await;
    match result {
        Ok((tcp, addr)) => {
            let ms = started.elapsed().as_millis();
            if ms > 1500 {
                log!("push channel: TCP connect to {addr} took {ms} ms (addresses tried: {list})");
            }
            Ok(tcp)
        }
        Err(e) => Err(format!("{e} (addresses tried: {list})")),
    }
}

/// Block until the server's host:port accepts a TCP connection (DNS + routing + firewall all
/// working), for at most `secs` seconds. Always returns: if the server stays unreachable the
/// agent starts anyway and keeps retrying by itself.
async fn wait_for_server(cfg: &Config, secs: u64) {
    let Ok(url) = reqwest::Url::parse(&cfg.server_url) else {
        log!("wait-network: cannot parse server_url; not waiting");
        return;
    };
    let host = url.host_str().unwrap_or_default().trim_matches(|c| c == '[' || c == ']').to_string();
    let port = url.port_or_known_default().unwrap_or(443);
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    let started = std::time::Instant::now();
    loop {
        if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(5), connect_tcp(&host, port)).await {
            log!("wait-network: {host}:{port} reachable after {:.1}s", started.elapsed().as_secs_f32());
            return;
        }
        if std::time::Instant::now() >= deadline {
            log!("wait-network: {host}:{port} still unreachable after {secs}s; starting anyway (the agent keeps retrying)");
            return;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

enum Listen {
    /// Connection ended or could not be made; try again later.
    Dropped { was_connected: bool },
    /// The server no longer accepts our token: register again.
    AuthLost,
}

/// Hold the push channel open and sync whenever the server sends UPDATE.
/// While idle this sends and receives nothing (no application pings).
/// Current identity for the server's host list. `local_ips` runs a command and may resolve DNS,
/// so it stays off the async threads.
async fn current_hello(cfg: &Config) -> Hello {
    let url = cfg.server_url.clone();
    let ips = tokio::task::spawn_blocking(move || local_ips(&url)).await.unwrap_or_default();
    Hello { hostname: hostname(), ips, agent_version: VERSION.into() }
}

async fn listen(cfg: &Config, http: &reqwest::Client, state: &mut State) -> Listen {
    use socket2::{SockRef, TcpKeepalive};
    let dropped = |msg: String| {
        log!("{msg}");
        Listen::Dropped { was_connected: false }
    };
    let Some(token) = state.token.clone() else { return Listen::AuthLost };
    let ws_url = cfg.url("/agent/v1/ws").replacen("http", "ws", 1); // http->ws, https->wss
    let mut req = match ws_url.into_client_request() {
        Ok(r) => r,
        Err(e) => return dropped(format!("bad server_url: {e}")),
    };
    req.headers_mut().insert("Authorization", format!("Bearer {token}").parse().unwrap());

    let uri = req.uri().clone();
    let port = uri.port_u16().unwrap_or(if uri.scheme_str() == Some("wss") { 443 } else { 80 });
    let tcp = match connect_tcp(uri.host().unwrap_or_default(), port).await {
        Ok(t) => t,
        Err(e) => return dropped(format!("push channel: connect: {e}")),
    };
    if cfg.keepalive_secs > 0 {
        let d = Duration::from_secs(cfg.keepalive_secs);
        if let Err(e) = SockRef::from(&tcp).set_tcp_keepalive(&TcpKeepalive::new().with_time(d).with_interval(d).with_retries(3)) {
            log!("warning: cannot enable TCP keepalive: {e}");
        }
    }
    let mut ws = match client_async_tls_with_config(req, tcp, None, cfg.tls.clone().map(Connector::Rustls)).await {
        Ok((ws, _)) => ws,
        Err(WsError::Http(r)) if r.status() == 401 => {
            state.token = None;
            return Listen::AuthLost;
        }
        Err(e) => return dropped(format!("push channel: {}", chain(&e))),
    };
    log!("push channel connected (idle; waiting for UPDATE)");

    let mut tick = (cfg.resync_interval_secs > 0).then(|| tokio::time::interval(Duration::from_secs(cfg.resync_interval_secs.max(10))));
    if let Some(t) = tick.as_mut() {
        t.tick().await; // first tick is immediate
    }
    // Tell the server who we are on every connect (after a reboot the IP may have changed), and
    // again whenever the addresses change while connected.
    let mut last_hello = current_hello(cfg).await;
    let msg = serde_json::to_string(&ClientMessage::Hello(last_hello.clone())).unwrap();
    if ws.send(Message::Text(msg.into())).await.is_err() {
        return dropped("push channel: cannot send hello".into());
    }
    let mut sampler = (cfg.metrics_secs > 0).then(metrics::Sampler::new);
    let mut next_metric = tokio::time::Instant::now() + Duration::from_secs(2); // first sample soon, then every interval
    loop {
        tokio::select! {
            _ = async { if sampler.is_some() { tokio::time::sleep_until(next_metric).await } else { std::future::pending::<()>().await } } => {
                if let Some(sm) = sampler.as_mut() {
                    let msg = serde_json::to_string(&ClientMessage::Metrics(sm.sample())).unwrap();
                    if ws.send(Message::Text(msg.into())).await.is_err() { log!("push channel: cannot send metrics"); break; }
                    next_metric = tokio::time::Instant::now() + Duration::from_secs(cfg.metrics_secs);
                    let now = current_hello(cfg).await;
                    if now != last_hello {
                        let msg = serde_json::to_string(&ClientMessage::Hello(now.clone())).unwrap();
                        if ws.send(Message::Text(msg.into())).await.is_err() { log!("push channel: cannot send hello"); break; }
                        last_hello = now;
                    }
                }
            },
            msg = ws.next() => match msg {
                Some(Ok(Message::Text(t))) => match serde_json::from_str::<ServerMessage>(&t) {
                    Ok(ServerMessage::Update) => {
                        log!("UPDATE received");
                        if let Err(e) = sync(cfg, http, state).await { log!("sync failed: {e}"); }
                    }
                    Ok(ServerMessage::RunUpdate) => {
                        let cmd = cfg.update_command.clone().filter(|c| !c.trim().is_empty());
                        match (cmd, state.token.clone()) {
                            (Some(cmd), Some(token)) => {
                                log!("RUN-UPDATE received");
                                let (url, http, marker) = (cfg.url("/agent/v1/update-result"), http.clone(), update::marker_path(&cfg.state_file));
                                let timeout = Duration::from_secs(cfg.update_timeout_secs.max(60));
                                let keep = capabilities(cfg).update_keep > 0;
                                // Runs in the background so the push channel stays serviced.
                                tokio::spawn(async move {
                                    if let Some((ok, detail)) = update::run(marker.clone(), cmd, timeout, keep).await {
                                        let output = if keep { update::read_output(&marker) } else { None };
                                        match post_update_result(url, http, token, ok, detail, output).await {
                                            Ok(()) => update::clear(&marker),
                                            Err(e) => log!("{e} (will be retried at next start)"),
                                        }
                                    }
                                });
                            }
                            _ => log!("RUN-UPDATE received but no update_command is configured; ignoring"),
                        }
                    }
                    Ok(ServerMessage::Job { id, op }) => {
                        let pol = cfg.policy.clone();
                        let (url, http, token) = (cfg.url("/agent/v1/job-result"), http.clone(), state.token.clone());
                        tokio::spawn(async move {
                            log!("job {id}: {}", op.summary());
                            let (ok, output) = jobs::run(&pol, op).await;
                            log!("job {id}: {}", if ok { "ok" } else { "FAILED" });
                            let Some(token) = token else { return };
                            for attempt in 1..=3u64 {
                                let r = http.post(&url).bearer_auth(&token).json(&JobResult { id, ok, output: output.clone() }).send().await.and_then(|r| r.error_for_status());
                                match r {
                                    Ok(_) => return,
                                    Err(e) => {
                                        log!("job {id}: cannot report result (attempt {attempt}): {}", chain(&e));
                                        tokio::time::sleep(Duration::from_secs(5 * attempt)).await;
                                    }
                                }
                            }
                        });
                    }
                    Err(e) => log!("ignoring unknown server message: {e}"),
                },
                Some(Ok(Message::Close(_))) | None => { log!("push channel closed by server"); break; }
                Some(Err(e)) => { log!("push channel error: {e}"); break; }
                Some(Ok(_)) => {} // control frames handled by the library
            },
            _ = async { match tick.as_mut() { Some(t) => { t.tick().await; } None => std::future::pending::<()>().await } } => {
                if let Err(e) = sync(cfg, http, state).await { log!("periodic sync failed: {e}"); }
            }
        }
    }
    Listen::Dropped { was_connected: true }
}

/// Render an error with its full cause chain (reqwest hides TLS failures in `source()`).
fn chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        out.push_str(": ");
        out.push_str(&c.to_string());
        cur = c.source();
    }
    out
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let mut cfg_path = PathBuf::from("/etc/pubkey-agent/config.toml");
    let mut once = false;
    let mut wait_network: Option<u64> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" | "-c" => cfg_path = args.next().map(PathBuf::from).unwrap_or_else(|| usage()),
            "--once" => once = true,
            "--wait-network" => wait_network = Some(args.next().and_then(|v| v.parse().ok()).unwrap_or_else(|| usage())),
            _ => usage(),
        }
    }
    let cfg: Config = fs::read_to_string(&cfg_path)
        .map_err(|e| format!("cannot read {}: {e}", cfg_path.display()))
        .and_then(|s| toml::from_str(&s).map_err(|e| format!("invalid config: {e}")))
        .unwrap_or_else(|e| {
            eprintln!("error: {e}");
            std::process::exit(2)
        });
    if let Some(secs) = wait_network {
        wait_for_server(&cfg, secs).await;
        return;
    }
    let mut cfg = cfg;
    let tls = tls::build(cfg.ca_file.as_deref(), cfg.server_cert_sha256.as_deref()).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2)
    });
    if cfg.server_url.starts_with("http://") {
        if !cfg.allow_insecure_http {
            eprintln!("error: server_url is plain http://, so the enrolment token, host token and keys would travel unencrypted. Use https:// (see README), or set allow_insecure_http = true for testing.");
            std::process::exit(2);
        }
        log!("WARNING: server_url is plain http:// - keys and tokens are NOT encrypted");
    } else if !cfg.server_url.starts_with("https://") {
        eprintln!("error: server_url must start with https://");
        std::process::exit(2);
    }
    cfg.tls = Some(Arc::new(tls.clone()));
    cfg.metrics_secs = parse_interval(&cfg.metrics_interval).unwrap_or_else(|e| {
        eprintln!("error: metrics_interval: {e}");
        std::process::exit(2)
    });
    cfg.policy = Arc::new(build_policy(&cfg));
    let mut state = State::load(&cfg.state_file);
    let http = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .timeout(Duration::from_secs(30))
        .user_agent(format!("pubkey-agent/{VERSION}"))
        .build()
        .unwrap_or_else(|e| {
            eprintln!("error: cannot build HTTP client: {e}");
            std::process::exit(2)
        });

    if once {
        if let Err(e) = register(&cfg, &http, &mut state).await.and(Ok(())) {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        if let Err(e) = sync(&cfg, &http, &mut state).await {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }

    log!("pubkey-agent {VERSION} starting; server {}", cfg.server_url);
    // Network use: one registration + one sync at start (boot), then a single idle
    // connection that carries traffic only when the server pushes an UPDATE.
    let (mut backoff, mut need_setup) = (1u64, true);
    loop {
        if need_setup {
            let r = match register(&cfg, &http, &mut state).await {
                Ok(()) => match sync(&cfg, &http, &mut state).await {
                    Ok(()) => report_pending_update(&cfg, &http, &state).await,
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            };
            match r {
                Ok(()) => (need_setup, backoff) = (false, 5),
                Err(e) => {
                    log!("{e}; retrying in {backoff}s");
                    tokio::time::sleep(Duration::from_secs(backoff)).await;
                    backoff = (backoff * 2).min(300);
                    continue;
                }
            }
        }
        match listen(&cfg, &http, &mut state).await {
            Listen::AuthLost => {
                log!("token rejected by server; re-registering");
                need_setup = true;
                backoff = 1;
            }
            Listen::Dropped { was_connected } => {
                backoff = if was_connected { 5 } else { (backoff * 2).min(300) };
                tokio::time::sleep(Duration::from_secs(backoff)).await;
            }
        }
    }
}

fn usage() -> ! {
    eprintln!("usage: pubkey-agent [--config /etc/pubkey-agent/config.toml] [--once | --wait-network SECONDS]");
    std::process::exit(2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn usable_ip_filters_noise() {
        for ok in ["192.168.1.5", "10.0.0.2", "2001:db8::1", "fd00::5"] {
            assert!(usable_ip(&ok.parse().unwrap()), "{ok}");
        }
        for no in ["127.0.0.1", "::1", "169.254.1.1", "fe80::1", "febf::1", "224.0.0.1", "ff02::1", "0.0.0.0", "::"] {
            assert!(!usable_ip(&no.parse().unwrap()), "{no}");
        }
    }

    #[test]
    fn interface_ips_match_the_system() {
        let mine = interface_ips();
        for ip in String::from_utf8_lossy(&std::process::Command::new("hostname").arg("-I").output().unwrap().stdout).split_whitespace() {
            assert!(mine.iter().any(|m| m == ip), "{ip} missing from {mine:?}");
        }
    }

    #[test]
    fn intervals() {
        for (i, secs) in [("10s", 10), ("30s", 30), ("1m", 60), ("5m", 300), ("1h", 3600), ("5h", 18000), ("1d", 86400), ("45", 45), (" 2M ", 120), ("off", 0), ("0", 0), ("", 0)] {
            assert_eq!(parse_interval(i), Ok(secs), "{i}");
        }
        for bad in ["abc", "-5s", "8d", "1.5m", "m"] {
            assert!(parse_interval(bad).is_err(), "{bad}");
        }
    }

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn dead_first_address_costs_only_the_stagger() {
        // The first address "hangs" for a long time; the second answers at once.
        let start = std::time::Instant::now();
        let (v, addr) = race(vec![a("[2001:db8::1]:443"), a("192.0.2.1:443")], Duration::from_millis(100), |addr| async move {
            if addr.is_ipv6() {
                tokio::time::sleep(Duration::from_secs(120)).await;
                Err(Error::new(ErrorKind::TimedOut, "dead"))
            } else {
                Ok("connected")
            }
        })
        .await
        .unwrap();
        assert_eq!((v, addr), ("connected", a("192.0.2.1:443")));
        assert!(start.elapsed() < Duration::from_secs(2), "took {:?}", start.elapsed());
    }

    #[tokio::test]
    async fn first_address_wins_when_healthy() {
        let (_, addr) = race(vec![a("192.0.2.1:1"), a("192.0.2.2:1")], Duration::from_millis(300), |_| async { Ok(()) }).await.unwrap();
        assert_eq!(addr, a("192.0.2.1:1"));
    }

    #[tokio::test]
    async fn all_failing_reports_every_error() {
        let e = race::<(), _, _>(vec![a("192.0.2.1:1"), a("192.0.2.2:1")], Duration::from_millis(10), |_| async { Err(Error::new(ErrorKind::ConnectionRefused, "refused")) })
            .await
            .unwrap_err();
        assert!(e.contains("192.0.2.1:1") && e.contains("192.0.2.2:1"), "{e}");
    }

    #[tokio::test]
    async fn connect_tcp_reaches_a_local_listener() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        assert!(connect_tcp("localhost", port).await.is_ok());
    }
}
