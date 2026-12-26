//! pubkey-server: central controller that decides which SSH public keys are
//! installed for which unix users on which hosts, and pushes UPDATE
//! notifications to connected agents.
//!
//! Network policy: the server never talks to an agent on its own. Editing keys or
//! grants only changes the database (hosts then show as "pending"); an UPDATE is
//! sent solely when an admin presses a Push button / calls POST /api/push. There are
//! no pings or other background traffic on idle agent connections.
//!
//! Configuration (environment):
//!   PKM_ADMIN_TOKEN   required  bearer token for the admin API / web UI
//!   PKM_ENROLL_TOKEN  required  shared secret agents use to register first time
//!   PKM_LISTEN        default 0.0.0.0:8080
//!   PKM_DB            default pubkey.db
//!   PKM_TRUST_PROXY   set to 1 to take the host IP from X-Forwarded-For
//!   PKM_TLS_CERT / PKM_TLS_KEY   PEM files; when set the server speaks HTTPS/WSS itself
//!                     (self-signed is fine: create one with `pubkey-server gen-cert`)
//!
//! Subcommand:
//!   pubkey-server gen-cert --san <dns-or-ip> [--san ...] [--out DIR]

use axum::{
    extract::{DefaultBodyLimit, Request},
    middleware::{self, Next},
    response::sse::{Event as SseEvent, KeepAlive, Sse},
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, Path, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use futures_util::{SinkExt, StreamExt};
use pubkey_common::*;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::mpsc;

mod auth;
mod jobs;
mod metrics;

/// Lock a mutex even if another thread panicked while holding it: one bug must not turn into
/// every later request failing until the server is restarted.
trait LockExt<T> {
    fn lk(&self) -> std::sync::MutexGuard<'_, T>;
}
impl<T> LockExt<T> for Mutex<T> {
    fn lk(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|e| e.into_inner())
    }
}

type ApiErr = (StatusCode, String);
type ApiResult<T> = Result<Json<T>, ApiErr>;

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}
fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
}
/// A host that has not answered a push within this long is considered to have failed it.
const PUSH_REPLY_TIMEOUT_MS: i64 = 30_000;
/// An update (which may include a reboot) that has not reported back within this long counts as failed.
const UPDATE_TIMEOUT_MS: i64 = 3 * 3600 * 1000;
fn ise<E: std::fmt::Display>(e: E) -> ApiErr {
    eprintln!("internal error: {e}");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
}
fn bad<E: ToString>(e: E) -> ApiErr {
    (StatusCode::BAD_REQUEST, e.to_string())
}
fn unauthorized() -> ApiErr {
    (StatusCode::UNAUTHORIZED, "unauthorized".into())
}
fn random_token() -> String {
    let bytes: [u8; 32] = rand::random();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Conn {
    id: u64,
    tx: mpsc::UnboundedSender<ServerMessage>,
    /// The agent's metrics interval in ms (0 = it sends none). Used to notice silent hosts.
    metrics_ms: i64,
}

/// What changed, pushed to open browser tabs so they reload only what is needed.
#[derive(Clone, Copy, Debug)]
enum EventKind {
    /// A host connected, disconnected, registered, reported or changed state.
    Hosts,
    /// Keys or grants changed (this also changes which hosts are "pending").
    Data,
    /// New resource samples arrived.
    Metrics,
}

tokio::task_local! {
    /// The client address of the request being handled, so every audit entry can record where the
    /// action came from without each handler having to pass it along.
    static CLIENT_IP: String;
}

fn env_days(k: &str, default: i64) -> i64 {
    std::env::var(k).ok().and_then(|v| v.parse().ok()).filter(|d: &i64| *d > 0).unwrap_or(default)
}

/// Failed (401) requests from one address allowed per window before it is blocked for the rest of it.
const IP_MAX_FAILS: u32 = 20;
const IP_WINDOW_MS: i64 = 5 * 60 * 1000;

/// A connected agent that has sent nothing for this long (3 missed metrics samples plus grace)
/// is treated as gone: its connection is dropped and its dot turns grey.
fn silence_limit_ms(metrics_ms: i64) -> i64 {
    (3 * metrics_ms + 10_000).max(30_000)
}

struct App {
    db: Mutex<Connection>,
    admin_hash: String,
    enroll_hash: String,
    trust_proxy: bool,
    /// Connected agents (one live connection per host).
    hub: Mutex<HashMap<i64, Conn>>,
    next_conn: AtomicU64,
    /// Failed logins per "username|address": (count, time of the last failure in ms).
    login_fail: Mutex<HashMap<String, (u32, i64)>>,
    last_metric: Mutex<HashMap<i64, i64>>,
    metrics_retention_days: i64,
    events: tokio::sync::broadcast::Sender<EventKind>,
    /// Last time anything arrived from each connected agent (ms).
    activity: Mutex<HashMap<i64, i64>>,
    last_metrics_event: Mutex<i64>,
    /// 401s per client address: (count, window start ms). Slows token / password guessing.
    ip_fail: Mutex<HashMap<String, (u32, i64)>>,
    /// Password hashing is expensive; never run more than a few at once.
    hash_sem: tokio::sync::Semaphore,
    audit_retention_days: i64,
    jobs_retention_days: i64,
}
type St = State<Arc<App>>;

const SCHEMA: &str = "
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS hosts (
  id INTEGER PRIMARY KEY,
  machine_id TEXT NOT NULL UNIQUE,
  hostname TEXT NOT NULL,
  ips TEXT NOT NULL DEFAULT '',
  remote_ip TEXT NOT NULL DEFAULT '',
  agent_version TEXT NOT NULL DEFAULT '',
  token_hash TEXT NOT NULL,
  registered_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  report_revision TEXT,
  report_at INTEGER,
  report_json TEXT,
  push_ms INTEGER,
  report_ms INTEGER,
  can_update INTEGER NOT NULL DEFAULT 0,
  update_state TEXT,
  update_ms INTEGER,
  update_detail TEXT,
  caps TEXT
);
CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pw_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'admin',
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_login INTEGER
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY,
  ts_ms INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY,
  host_id INTEGER NOT NULL,
  op TEXT NOT NULL,
  summary TEXT NOT NULL,
  status TEXT NOT NULL,
  output TEXT NOT NULL DEFAULT '',
  created_ms INTEGER NOT NULL,
  finished_ms INTEGER,
  actor TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS jobs_host ON jobs(host_id, id);
CREATE TABLE IF NOT EXISTS update_runs (
  id INTEGER PRIMARY KEY,
  host_id INTEGER NOT NULL,
  started_ms INTEGER,
  finished_ms INTEGER NOT NULL,
  ok INTEGER NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  output TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS update_runs_host ON update_runs(host_id, id);
CREATE TABLE IF NOT EXISTS metrics (
  host_id INTEGER NOT NULL,
  ts_ms INTEGER NOT NULL,
  cpu REAL, mem_total INTEGER, mem_used INTEGER, swap_total INTEGER, swap_used INTEGER, load1 REAL,
  disk_r INTEGER, disk_w INTEGER, net_rx INTEGER, net_tx INTEGER, fs_total INTEGER, fs_used INTEGER, uptime INTEGER
);
CREATE INDEX IF NOT EXISTS metrics_host_ts ON metrics(host_id, ts_ms);
CREATE TABLE IF NOT EXISTS keys (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  public_key TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL
);
-- host_id 0 means 'every host'.
CREATE TABLE IF NOT EXISTS grants (
  id INTEGER PRIMARY KEY,
  key_id INTEGER NOT NULL REFERENCES keys(id) ON DELETE CASCADE,
  unix_user TEXT NOT NULL,
  host_id INTEGER NOT NULL DEFAULT 0,
  UNIQUE(key_id, unix_user, host_id)
);
";

impl App {
    fn host_for_token(&self, h: &HeaderMap) -> Result<i64, ApiErr> {
        let t = bearer(h).ok_or_else(unauthorized)?;
        let db = self.db.lk();
        db.query_row("SELECT id FROM hosts WHERE token_hash = ?", [sha256_hex(t)], |r| r.get(0))
            .optional()
            .map_err(ise)?
            .ok_or_else(unauthorized)
    }

    /// Ask connected agents to re-sync. `None` = all hosts. Returns the ids that were
    /// sent the UPDATE and records the push time for each, so the UI can tell whether
    /// the agent answered.
    fn notify(&self, hosts: Option<&[i64]>) -> Vec<i64> {
        let sent: Vec<i64> = {
            let hub = self.hub.lk();
            hub.iter()
                .filter(|(id, c)| hosts.map_or(true, |h| h.contains(id)) && c.tx.send(ServerMessage::Update).is_ok())
                .map(|(id, _)| *id)
                .collect()
        };
        let db = self.db.lk();
        for id in &sent {
            let _ = db.execute(
                "UPDATE hosts SET push_ms=?, update_state = CASE WHEN update_state='running' THEN update_state ELSE NULL END WHERE id=?",
                params![now_ms(), id],
            );
        }
        drop(db);
        if !sent.is_empty() {
            self.changed();
        }
        sent
    }

    /// Tell connected, update-capable agents to run their local update command. Returns
    /// (ids started, hostnames skipped). Hosts already updating are left alone.
    fn start_updates(&self, hosts: Option<&[i64]>) -> (Vec<i64>, Vec<String>) {
        let db = self.db.lk();
        let hub = self.hub.lk();
        let (mut started, mut skipped) = (vec![], vec![]);
        let mut st = db.prepare("SELECT id, hostname, can_update, update_state FROM hosts ORDER BY id").unwrap();
        let rows: Vec<(i64, String, bool, Option<String>)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0, r.get(3)?)))
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        for (id, name, can, state) in rows {
            if hosts.map_or(false, |h| !h.contains(&id)) {
                continue;
            }
            let ok = can && state.as_deref() != Some("running") && hub.get(&id).map_or(false, |c| c.tx.send(ServerMessage::RunUpdate).is_ok());
            if ok {
                let _ = db.execute("UPDATE hosts SET update_state='running', update_ms=?, update_detail='' WHERE id=?", params![now_ms(), id]);
                started.push(id);
            } else {
                skipped.push(name);
            }
        }
        drop(hub);
        drop(st);
        drop(db);
        if !started.is_empty() {
            self.changed();
        }
        (started, skipped)
    }

    fn ip_blocked(&self, ip: &str) -> bool {
        let f = self.ip_fail.lk();
        f.get(ip).map_or(false, |(n, start)| *n >= IP_MAX_FAILS && now_ms() - start < IP_WINDOW_MS)
    }
    fn ip_failed(&self, ip: &str) {
        let now = now_ms();
        let mut f = self.ip_fail.lk();
        if f.len() > 10_000 {
            f.retain(|_, (_, start)| now - *start < IP_WINDOW_MS);
            if f.len() > 10_000 {
                f.clear();
            }
        }
        let e = f.entry(ip.to_string()).or_insert((0, now));
        if now - e.1 >= IP_WINDOW_MS {
            *e = (0, now);
        }
        e.0 += 1;
    }
    /// Forget expired failure records (called hourly).
    fn prune_security_state(&self) {
        let now = now_ms();
        self.ip_fail.lk().retain(|_, (_, start)| now - *start < IP_WINDOW_MS);
        self.login_fail.lk().retain(|_, (_, last)| now - *last < auth::LOCKOUT_MS);
    }

    fn changed(&self) {
        let _ = self.events.send(EventKind::Hosts);
    }
    fn data_changed(&self) {
        let _ = self.events.send(EventKind::Data);
    }
    /// At most one metrics event per second, however many agents report.
    fn metrics_changed(&self) {
        let mut last = self.last_metrics_event.lk();
        if now_ms() - *last >= 1000 {
            *last = now_ms();
            let _ = self.events.send(EventKind::Metrics);
        }
    }

    /// Drop connections of agents that have gone silent (power loss, cable pulled, frozen host):
    /// TCP alone may keep such a connection "open" for hours. Only agents that report metrics can
    /// be judged this way.
    fn drop_silent_agents(&self) {
        let now = now_ms();
        let gone: Vec<i64> = {
            let act = self.activity.lk();
            self.hub
                .lk()
                .iter()
                .filter(|(id, c)| c.metrics_ms > 0 && now - act.get(id).copied().unwrap_or(now) > silence_limit_ms(c.metrics_ms))
                .map(|(id, _)| *id)
                .collect()
        };
        if !gone.is_empty() {
            let mut hub = self.hub.lk();
            for id in &gone {
                hub.remove(id); // dropping the sender closes the socket task
                println!("host {id} went silent; marked offline");
            }
            drop(hub);
            self.changed();
        }
    }

    fn is_online(&self, id: i64) -> bool {
        self.hub.lk().contains_key(&id)
    }
}

/// DER bytes of the first certificate in a PEM file (for logging its fingerprint).
fn pem_first_cert_der(pem: &str) -> Option<Vec<u8>> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let body = pem.split("-----BEGIN CERTIFICATE-----").nth(1)?.split("-----END CERTIFICATE-----").next()?;
    STANDARD.decode(body.split_whitespace().collect::<String>()).ok()
}

fn bearer(h: &HeaderMap) -> Option<&str> {
    h.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ")
}

fn desired_for(db: &Connection, host_id: i64) -> rusqlite::Result<DesiredState> {
    let mut st = db.prepare(
        "SELECT g.unix_user, k.public_key FROM grants g JOIN keys k ON k.id = g.key_id
         WHERE g.host_id IN (0, ?) ORDER BY g.unix_user, k.id",
    )?;
    let mut users: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in st.query_map([host_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (u, k) = row?;
        let list = users.entry(u).or_default();
        if !list.contains(&k) {
            list.push(k);
        }
    }
    Ok(DesiredState::new(users))
}

/// The client's address. Behind one trusted reverse proxy (PKM_TRUST_PROXY=1) it is the LAST entry
/// of X-Forwarded-For: that is the one the proxy itself appended. Earlier entries are whatever the
/// client claimed, so they must never be trusted.
fn client_ip(app: &App, h: &HeaderMap, peer: SocketAddr) -> String {
    if app.trust_proxy {
        if let Some(ip) = h.get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(last_forwarded) {
            return ip;
        }
    }
    peer.ip().to_string()
}

/// The last, valid IP address in an X-Forwarded-For value.
fn last_forwarded(v: &str) -> Option<String> {
    let ip = v.rsplit(',').next()?.trim();
    (ip.len() <= 64 && ip.parse::<std::net::IpAddr>().is_ok()).then(|| ip.to_string())
}

// ------------------------------------------------------------ agent API

async fn register(
    State(app): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> ApiResult<RegisterResponse> {
    if req.machine_id.trim().is_empty() || req.machine_id.len() > 128 || req.hostname.len() > 255 {
        return Err(bad("invalid machine_id/hostname"));
    }
    let ips = req.ips.iter().take(16).cloned().collect::<Vec<_>>().join(",");
    let remote = client_ip(&app, &headers, peer);
    let caps_json = serde_json::to_string(&req.caps).map_err(ise)?;
    let db = app.db.lk();

    // Existing host presenting its own token: just refresh details.
    if let Some(t) = bearer(&headers) {
        let id: Option<i64> = db
            .query_row(
                "SELECT id FROM hosts WHERE token_hash = ? AND machine_id = ?",
                params![sha256_hex(t), req.machine_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(ise)?;
        if let Some(id) = id {
            db.execute(
                "UPDATE hosts SET hostname=?, ips=?, remote_ip=?, agent_version=?, last_seen=?, can_update=?, caps=? WHERE id=?",
                params![req.hostname, ips, remote, req.agent_version, now(), req.can_update, caps_json, id],
            )
            .map_err(ise)?;
            drop(db);
            app.changed();
            return Ok(Json(RegisterResponse { host_id: id, token: None }));
        }
    }

    // Otherwise the shared enrollment token is required (new or re-imaged host).
    match &req.enroll_token {
        Some(t) if sha256_hex(t) == app.enroll_hash => {}
        _ => return Err(unauthorized()),
    }
    // Anyone holding the shared enrolment secret could otherwise replace the token of a host that
    // is up and running. A host that is connected right now cannot be re-enrolled; to re-image
    // one, remove it in the web UI first (or wait until it is offline).
    let existing: Option<i64> = db.query_row("SELECT id FROM hosts WHERE machine_id = ?", [&req.machine_id], |r| r.get(0)).optional().map_err(ise)?;
    if let Some(eid) = existing {
        if app.is_online(eid) {
            return Err((StatusCode::CONFLICT, "this machine is already enrolled and connected; remove it in the web UI before re-enrolling it".into()));
        }
    }
    let token = random_token();
    db.execute(
        "INSERT INTO hosts(machine_id,hostname,ips,remote_ip,agent_version,token_hash,registered_at,last_seen,can_update,caps)
         VALUES(?,?,?,?,?,?,?,?,?,?)
         ON CONFLICT(machine_id) DO UPDATE SET hostname=excluded.hostname, ips=excluded.ips,
           remote_ip=excluded.remote_ip, agent_version=excluded.agent_version,
           token_hash=excluded.token_hash, last_seen=excluded.last_seen, can_update=excluded.can_update, caps=excluded.caps",
        params![req.machine_id, req.hostname, ips, remote, req.agent_version, sha256_hex(&token), now(), now(), req.can_update, caps_json],
    )
    .map_err(ise)?;
    let id: i64 = db
        .query_row("SELECT id FROM hosts WHERE machine_id = ?", [&req.machine_id], |r| r.get(0))
        .map_err(ise)?;
    drop(db);
    app.changed();
    app.audit_raw("agent", if existing.is_some() { "host.re-enroll" } else { "host.enroll" }, &req.hostname, &format!("host #{id}"), &remote);
    println!("registered host {id} ({}) from {remote}", req.hostname);
    Ok(Json(RegisterResponse { host_id: id, token: Some(token) }))
}

async fn agent_desired(State(app): St, headers: HeaderMap) -> ApiResult<DesiredState> {
    let id = app.host_for_token(&headers)?;
    let db = app.db.lk();
    db.execute("UPDATE hosts SET last_seen=? WHERE id=?", params![now(), id]).map_err(ise)?;
    Ok(Json(desired_for(&db, id).map_err(ise)?))
}

async fn agent_report(State(app): St, headers: HeaderMap, Json(rep): Json<SyncReport>) -> ApiResult<Value> {
    let id = app.host_for_token(&headers)?;
    let db = app.db.lk();
    db.execute(
        "UPDATE hosts SET report_revision=?, report_at=?, report_ms=?, report_json=?, last_seen=? WHERE id=?",
        params![rep.revision, now(), now_ms(), serde_json::to_string(&rep.results).map_err(ise)?, now(), id],
    )
    .map_err(ise)?;
    drop(db);
    app.changed();
    Ok(Json(json!({"ok": true})))
}

async fn agent_update_result(State(app): St, headers: HeaderMap, Json(r): Json<UpdateResult>) -> ApiResult<Value> {
    let id = app.host_for_token(&headers)?;
    let detail: String = r.detail.chars().take(500).collect();
    let db = app.db.lk();
    // Keep the output of the last N runs, N being what the host's own config.toml asks for (at most 50).
    if let Some(output) = &r.output {
        let (started, caps): (Option<i64>, Option<String>) = db
            .query_row("SELECT update_ms, caps FROM hosts WHERE id=?", [id], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(ise)?;
        let keep = caps.and_then(|c| serde_json::from_str::<Capabilities>(&c).ok()).map_or(0, |c| c.update_keep.min(50));
        if keep > 0 {
            let mut out = output.as_str();
            const CAP: usize = 1_000_000;
            if out.len() > CAP {
                let mut cut = out.len() - CAP;
                while !out.is_char_boundary(cut) {
                    cut += 1;
                }
                out = &out[cut..];
            }
            db.execute(
                "INSERT INTO update_runs(host_id, started_ms, finished_ms, ok, detail, output) VALUES(?,?,?,?,?,?)",
                params![id, started, now_ms(), r.ok, detail, out],
            )
            .map_err(ise)?;
            db.execute(
                "DELETE FROM update_runs WHERE host_id = ?1 AND id NOT IN (SELECT id FROM update_runs WHERE host_id = ?1 ORDER BY id DESC LIMIT ?2)",
                params![id, keep],
            )
            .map_err(ise)?;
        }
    }
    db.execute(
        "UPDATE hosts SET update_state=?, update_detail=?, last_seen=? WHERE id=?",
        params![if r.ok { "ok" } else { "failed" }, detail, now(), id],
    )
    .map_err(ise)?;
    drop(db);
    app.changed();
    println!("host {id} update {}: {detail}", if r.ok { "finished" } else { "FAILED" });
    Ok(Json(json!({"ok": true})))
}

async fn agent_ws(
    State(app): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiErr> {
    let id = app.host_for_token(&headers)?;
    let ip = client_ip(&app, &headers, peer);
    Ok(ws.max_message_size(256 * 1024).max_frame_size(256 * 1024).on_upgrade(move |sock| agent_socket(app, id, sock, ip)))
}

async fn agent_socket(app: Arc<App>, host_id: i64, sock: WebSocket, remote_ip: String) {
    let conn_id = app.next_conn.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::unbounded_channel();
    // How often this agent reports (from the capabilities it registered with); 0 = never.
    let metrics_ms = {
        let db = app.db.lk();
        let caps: Option<String> = db.query_row("SELECT caps FROM hosts WHERE id=?", [host_id], |r| r.get(0)).ok();
        let _ = db.execute("UPDATE hosts SET remote_ip=?, last_seen=? WHERE id=?", params![remote_ip, now(), host_id]);
        caps.and_then(|c| serde_json::from_str::<Capabilities>(&c).ok()).map_or(0, |c| c.metrics_secs as i64 * 1000)
    };
    app.activity.lk().insert(host_id, now_ms());
    // A newer connection replaces (and thereby closes) an older one.
    app.hub.lk().insert(host_id, Conn { id: conn_id, tx, metrics_ms });
    println!("host {host_id} connected");
    app.changed();

    let (mut sink, mut stream) = sock.split();
    loop {
        tokio::select! {
            msg = rx.recv() => match msg {
                Some(m) => {
                    let text = serde_json::to_string(&m).unwrap();
                    if sink.send(Message::Text(text.into())).await.is_err() { break; }
                }
                None => break, // replaced by a newer connection, or dropped as silent
            },
            incoming = stream.next() => match incoming {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(Message::Text(t))) => {
                    app.activity.lk().insert(host_id, now_ms());
                    match serde_json::from_str::<ClientMessage>(&t) {
                        Ok(ClientMessage::Metrics(m)) => {
                            app.store_metrics(host_id, &m);
                            // "Seen" is the last time anything was heard from the host.
                            let _ = app.db.lk().execute("UPDATE hosts SET last_seen=? WHERE id=?", params![now(), host_id]);
                            app.metrics_changed();
                        }
                        Ok(ClientMessage::Hello(h)) => {
                            if h.hostname.len() <= 255 && h.agent_version.len() <= 64 {
                                let ips = h.ips.iter().take(16).filter(|i| i.len() <= 64).cloned().collect::<Vec<_>>().join(",");
                                let db = app.db.lk();
                                let _ = db.execute(
                                    "UPDATE hosts SET hostname=?, ips=?, agent_version=?, last_seen=? WHERE id=?",
                                    params![h.hostname, ips, h.agent_version, now(), host_id],
                                );
                                drop(db);
                                app.changed();
                            }
                        }
                        Err(_) => {}
                    }
                }
                Some(Ok(_)) => {
                    app.activity.lk().insert(host_id, now_ms()); // pongs count too
                }
            },
        }
    }
    let was_current = {
        let mut hub = app.hub.lk();
        let cur = hub.get(&host_id).map_or(false, |c| c.id == conn_id);
        if cur {
            hub.remove(&host_id);
        }
        cur
    };
    if was_current {
        app.activity.lk().remove(&host_id);
        app.changed();
    }
    println!("host {host_id} disconnected");
}

/// Live change notifications for the web UI (Server-Sent Events). Nothing is sent while nothing
/// changes except a comment line every 25 s to keep proxies from closing the connection.
async fn events(State(app): St, h: HeaderMap) -> Result<Response, ApiErr> {
    app.can_view(&h)?;
    let rx = app.events.subscribe();
    let first = futures_util::stream::once(async { Ok::<_, std::convert::Infallible>(SseEvent::default().event("ready").data("1")) });
    let rest = futures_util::stream::unfold(rx, |mut rx| async move {
        use tokio::sync::broadcast::error::RecvError;
        let name = match rx.recv().await {
            Ok(EventKind::Hosts) => "hosts",
            Ok(EventKind::Data) => "data",
            Ok(EventKind::Metrics) => "metrics",
            Err(RecvError::Lagged(_)) => "data", // missed some: tell the page to reload everything
            Err(RecvError::Closed) => return None,
        };
        Some((Ok::<_, std::convert::Infallible>(SseEvent::default().event(name).data("1")), rx))
    });
    let mut resp = Sse::new(first.chain(rest))
        .keep_alive(KeepAlive::new().interval(std::time::Duration::from_secs(25)))
        .into_response();
    resp.headers_mut().insert("x-accel-buffering", "no".parse().unwrap());
    resp.headers_mut().insert("cache-control", "no-cache, no-transform".parse().unwrap());
    Ok(resp)
}

// ------------------------------------------------------------ admin API

#[derive(Serialize)]
struct HostView {
    id: i64,
    hostname: String,
    ips: Vec<String>,
    remote_ip: String,
    agent_version: String,
    online: bool,
    registered_at: i64,
    last_seen: i64,
    desired_revision: String,
    reported_revision: Option<String>,
    in_sync: bool,
    report_at: Option<i64>,
    results: Value,
    /// "ok" (green) | "failed" (red) | "offline" (grey) | "waiting" / "updating" (amber, transient) | "idle" (grey)
    status: &'static str,
    status_detail: String,
    /// The agent has an `update_command` configured.
    can_update: bool,
    caps: Capabilities,
}

/// Colour state for a host's dot. Offline always wins; otherwise it reflects the last
/// push: unanswered pushes are "waiting" and then "failed" after the timeout, answered
/// ones are "ok" or "failed" according to what the agent reported.
fn push_status(
    online: bool,
    push_ms: Option<i64>,
    report_ms: Option<i64>,
    results: &Value,
    upd: (Option<&str>, Option<i64>, &str),
    now_ms: i64,
) -> (&'static str, String) {
    let (upd_state, upd_ms, upd_detail) = upd;
    // A running update beats everything, including "offline": the host is probably rebooting.
    if upd_state == Some("running") {
        return if now_ms - upd_ms.unwrap_or(0) > UPDATE_TIMEOUT_MS {
            ("failed", "The update did not report back in time".into())
        } else {
            ("updating", "Update in progress".into())
        };
    }
    if !online {
        return ("offline", "Offline: the agent has no open connection to the server".into());
    }
    if upd_state == Some("failed") {
        return ("failed", format!("The update command failed: {upd_detail}"));
    }
    if let Some(p) = push_ms {
        if report_ms.map_or(true, |r| r < p) {
            let age = now_ms - p;
            return if age > PUSH_REPLY_TIMEOUT_MS {
                ("failed", format!("The agent did not answer the last push ({}s ago)", age / 1000))
            } else {
                ("waiting", "Push sent; waiting for the agent's reply".into())
            };
        }
    }
    if report_ms.is_none() {
        return ("idle", "Connected; nothing has been applied yet".into());
    }
    let failures: Vec<String> = results
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|r| r["ok"] == json!(false))
                .map(|r| format!("{}: {}", r["user"].as_str().unwrap_or("?"), r["message"].as_str().unwrap_or("failed")))
                .collect()
        })
        .unwrap_or_default();
    let what = if push_ms.is_some() { "last push" } else { "start-up sync" };
    if failures.is_empty() {
        ("ok", format!("The {what} was applied successfully"))
    } else {
        ("failed", format!("The {what} failed: {}", failures.join("; ")))
    }
}

async fn list_hosts(State(app): St, h: HeaderMap) -> ApiResult<Vec<HostView>> {
    app.can_view(&h)?;
    let db = app.db.lk();
    let mut st = db
        .prepare(
            "SELECT id,hostname,ips,remote_ip,agent_version,registered_at,last_seen,
                    report_revision,report_at,report_json,push_ms,report_ms,can_update,update_state,update_ms,update_detail,caps FROM hosts ORDER BY hostname, id",
        )
        .map_err(ise)?;
    let rows = st
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?, r.get::<_, Option<String>>(7)?, r.get::<_, Option<i64>>(8)?,
                r.get::<_, Option<String>>(9)?, r.get::<_, Option<i64>>(10)?, r.get::<_, Option<i64>>(11)?,
                r.get::<_, i64>(12)? != 0, r.get::<_, Option<String>>(13)?, r.get::<_, Option<i64>>(14)?,
                r.get::<_, Option<String>>(15)?, r.get::<_, Option<String>>(16)?,
            ))
        })
        .map_err(ise)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(ise)?;
    let mut out = vec![];
    for (id, hostname, ips, remote_ip, agent_version, registered_at, last_seen, rrev, rat, rjson, push_ms, report_ms, can_update, upd_state, upd_ms, upd_detail, caps) in rows {
        let desired = desired_for(&db, id).map_err(ise)?.revision;
        let results: Value = rjson.and_then(|j| serde_json::from_str(&j).ok()).unwrap_or(json!([]));
        let online = app.is_online(id);
        let (status, status_detail) = push_status(online, push_ms, report_ms, &results, (upd_state.as_deref(), upd_ms, upd_detail.as_deref().unwrap_or("")), now_ms());
        out.push(HostView {
            id,
            hostname,
            ips: ips.split(',').filter(|s| !s.is_empty()).map(String::from).collect(),
            remote_ip,
            agent_version,
            online,
            registered_at,
            last_seen,
            in_sync: rrev.as_deref() == Some(desired.as_str()),
            desired_revision: desired,
            reported_revision: rrev,
            report_at: rat,
            results,
            status,
            status_detail,
            can_update,
            caps: caps.and_then(|c| serde_json::from_str(&c).ok()).unwrap_or_default(),
        });
    }
    Ok(Json(out))
}

async fn delete_host(State(app): St, h: HeaderMap, Path(id): Path<i64>) -> ApiResult<Value> {
    let who = app.is_admin(&h)?;
    {
        let db = app.db.lk();
        db.execute("DELETE FROM grants WHERE host_id = ?", [id]).map_err(ise)?;
        db.execute("DELETE FROM jobs WHERE host_id = ?", [id]).map_err(ise)?;
        db.execute("DELETE FROM metrics WHERE host_id = ?", [id]).map_err(ise)?;
        db.execute("DELETE FROM update_runs WHERE host_id = ?", [id]).map_err(ise)?;
        db.execute("DELETE FROM hosts WHERE id = ?", [id]).map_err(ise)?;
    }
    app.audit(&who, "host.remove", &format!("#{id}"), "");
    app.hub.lk().remove(&id); // drops the sender, closing the socket
    app.data_changed();
    Ok(Json(json!({"ok": true})))
}

/// Remove every host and the grants that were specific to a host. Grants for "all hosts" and
/// all keys are kept. Open push connections are closed; any agent that is still running will
/// notice its token is gone and register again as a new host.
async fn delete_all_hosts(State(app): St, h: HeaderMap) -> ApiResult<Value> {
    let who = app.is_admin(&h)?;
    let removed = {
        let db = app.db.lk();
        db.execute("DELETE FROM grants WHERE host_id != 0", []).map_err(ise)?;
        db.execute("DELETE FROM jobs", []).map_err(ise)?;
        db.execute("DELETE FROM metrics", []).map_err(ise)?;
        db.execute("DELETE FROM update_runs", []).map_err(ise)?;
        db.execute("DELETE FROM hosts", []).map_err(ise)?
    };
    app.audit(&who, "host.remove_all", "", &format!("{removed} host(s)"));
    app.hub.lk().clear();
    app.data_changed();
    Ok(Json(json!({"removed": removed})))
}

/// The stored update runs of one host (newest first), without their output.
async fn list_update_runs(State(app): St, h: HeaderMap, Path(id): Path<i64>) -> ApiResult<Vec<Value>> {
    app.is_admin(&h)?;
    let db = app.db.lk();
    let mut st = db
        .prepare("SELECT id, started_ms, finished_ms, ok, detail, LENGTH(output) FROM update_runs WHERE host_id = ? ORDER BY id DESC")
        .map_err(ise)?;
    let v = st
        .query_map([id], |r| {
            Ok(json!({"id": r.get::<_, i64>(0)?, "started_ms": r.get::<_, Option<i64>>(1)?, "finished_ms": r.get::<_, i64>(2)?,
                      "ok": r.get::<_, i64>(3)? != 0, "detail": r.get::<_, String>(4)?, "bytes": r.get::<_, i64>(5)?}))
        })
        .map_err(ise)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(ise)?;
    Ok(Json(v))
}

/// One stored update run, with its output.
async fn get_update_run(State(app): St, h: HeaderMap, Path(id): Path<i64>) -> ApiResult<Value> {
    app.is_admin(&h)?;
    let db = app.db.lk();
    db.query_row("SELECT id, host_id, started_ms, finished_ms, ok, detail, output FROM update_runs WHERE id = ?", [id], |r| {
        Ok(json!({"id": r.get::<_, i64>(0)?, "host_id": r.get::<_, i64>(1)?, "started_ms": r.get::<_, Option<i64>>(2)?, "finished_ms": r.get::<_, i64>(3)?,
                  "ok": r.get::<_, i64>(4)? != 0, "detail": r.get::<_, String>(5)?, "output": r.get::<_, String>(6)?}))
    })
    .optional()
    .map_err(ise)?
    .map(Json)
    .ok_or((StatusCode::NOT_FOUND, "no such update run".into()))
}

async fn host_desired(State(app): St, h: HeaderMap, Path(id): Path<i64>) -> ApiResult<DesiredState> {
    app.can_view(&h)?;
    let db = app.db.lk();
    Ok(Json(desired_for(&db, id).map_err(ise)?))
}

#[derive(Serialize)]
struct KeyView {
    id: i64,
    name: String,
    public_key: String,
    created_at: i64,
}

async fn list_keys(State(app): St, h: HeaderMap) -> ApiResult<Vec<KeyView>> {
    app.can_view(&h)?;
    let db = app.db.lk();
    let mut st = db.prepare("SELECT id,name,public_key,created_at FROM keys ORDER BY name, id").map_err(ise)?;
    let v = st
        .query_map([], |r| Ok(KeyView { id: r.get(0)?, name: r.get(1)?, public_key: r.get(2)?, created_at: r.get(3)? }))
        .map_err(ise)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(ise)?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct NewKey {
    name: String,
    public_key: String,
}

async fn add_key(State(app): St, h: HeaderMap, Json(k): Json<NewKey>) -> ApiResult<Value> {
    let who = app.is_admin(&h)?;
    let key = validate_public_key(&k.public_key).map_err(bad)?;
    let name = k.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(bad("name must be 1-100 characters"));
    }
    let db = app.db.lk();
    match db.execute(
        "INSERT INTO keys(name, public_key, created_at) VALUES(?,?,?)",
        params![name, key, now()],
    ) {
        Ok(_) => {
            let id = db.last_insert_rowid();
            drop(db);
            app.audit(&who, "key.add", name, "");
            app.data_changed();
            Ok(Json(json!({"id": id})))
        }
        Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::ConstraintViolation => {
            Err((StatusCode::CONFLICT, "that public key already exists".into()))
        }
        Err(e) => Err(ise(e)),
    }
}

#[derive(Deserialize)]
struct EditKey {
    /// omitted = keep the current name
    name: Option<String>,
    /// omitted = keep the current key
    public_key: Option<String>,
}

/// Change a key's name and/or its public key. Grants reference the key by id, so every grant
/// follows the edit: hosts then show "pending" until pushed, and the old key is removed from
/// them (the agent installs exactly the server's list).
async fn edit_key(State(app): St, h: HeaderMap, Path(id): Path<i64>, Json(k): Json<EditKey>) -> ApiResult<Value> {
    let who = app.is_admin(&h)?;
    let new_key = k.public_key.as_deref().map(validate_public_key).transpose().map_err(bad)?;
    let new_name = k.name.as_deref().map(str::trim);
    if let Some(n) = new_name {
        if n.is_empty() || n.len() > 100 {
            return Err(bad("name must be 1-100 characters"));
        }
    }
    let db = app.db.lk();
    let (name, key): (String, String) = db
        .query_row("SELECT name, public_key FROM keys WHERE id = ?", [id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()
        .map_err(ise)?
        .ok_or((StatusCode::NOT_FOUND, "no such key".into()))?;
    let name = new_name.map(str::to_string).unwrap_or(name);
    let key = new_key.unwrap_or(key);
    match db.execute("UPDATE keys SET name = ?, public_key = ? WHERE id = ?", params![name, key, id]) {
        Ok(_) => {
            drop(db);
            app.audit(&who, "key.edit", &name, "");
            app.data_changed();
            Ok(Json(json!({"ok": true})))
        }
        Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::ConstraintViolation => {
            Err((StatusCode::CONFLICT, "another entry already has that public key".into()))
        }
        Err(e) => Err(ise(e)),
    }
}

async fn delete_key(State(app): St, h: HeaderMap, Path(id): Path<i64>) -> ApiResult<Value> {
    let who = app.is_admin(&h)?;
    app.db.lk().execute("DELETE FROM keys WHERE id = ?", [id]).map_err(ise)?;
    app.audit(&who, "key.delete", &format!("#{id}"), "");
    app.data_changed();
    Ok(Json(json!({"ok": true})))
}

#[derive(Serialize)]
struct GrantView {
    id: i64,
    key_id: i64,
    key_name: String,
    unix_user: String,
    /// null = every host
    host_id: Option<i64>,
}

async fn list_grants(State(app): St, h: HeaderMap) -> ApiResult<Vec<GrantView>> {
    app.can_view(&h)?;
    let db = app.db.lk();
    let mut st = db
        .prepare("SELECT g.id,g.key_id,k.name,g.unix_user,g.host_id FROM grants g JOIN keys k ON k.id=g.key_id ORDER BY g.host_id, g.unix_user, k.name")
        .map_err(ise)?;
    let v = st
        .query_map([], |r| {
            let hid: i64 = r.get(4)?;
            Ok(GrantView { id: r.get(0)?, key_id: r.get(1)?, key_name: r.get(2)?, unix_user: r.get(3)?, host_id: (hid != 0).then_some(hid) })
        })
        .map_err(ise)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(ise)?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct NewGrant {
    key_id: i64,
    unix_user: String,
    /// omitted / null = every host
    host_id: Option<i64>,
}

async fn add_grant(State(app): St, h: HeaderMap, Json(g): Json<NewGrant>) -> ApiResult<Value> {
    let who = app.is_admin(&h)?;
    validate_unix_user(&g.unix_user).map_err(bad)?;
    let host_id = g.host_id.unwrap_or(0);
    {
        let db = app.db.lk();
        let key_ok: bool = db.query_row("SELECT COUNT(*) FROM keys WHERE id=?", [g.key_id], |r| r.get::<_, i64>(0)).map_err(ise)? > 0;
        if !key_ok {
            return Err(bad("unknown key_id"));
        }
        if host_id != 0 {
            let host_ok = db.query_row("SELECT COUNT(*) FROM hosts WHERE id=?", [host_id], |r| r.get::<_, i64>(0)).map_err(ise)? > 0;
            if !host_ok {
                return Err(bad("unknown host_id"));
            }
        }
        db.execute(
            "INSERT OR IGNORE INTO grants(key_id, unix_user, host_id) VALUES(?,?,?)",
            params![g.key_id, g.unix_user, host_id],
        )
        .map_err(ise)?;
    }
    app.audit(&who, "grant.add", &format!("{} on {}", g.unix_user, if host_id == 0 { "all hosts".to_string() } else { format!("#{host_id}") }), &format!("key #{}", g.key_id));
    app.data_changed();
    Ok(Json(json!({"ok": true})))
}

async fn delete_grant(State(app): St, h: HeaderMap, Path(id): Path<i64>) -> ApiResult<Value> {
    let who = app.is_admin(&h)?;
    app.db.lk().execute("DELETE FROM grants WHERE id=?", [id]).map_err(ise)?;
    app.audit(&who, "grant.revoke", &format!("#{id}"), "");
    app.data_changed();
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize, Default)]
struct PushReq {
    /// omitted / null = all hosts
    host_ids: Option<Vec<i64>>,
}

async fn push(State(app): St, h: HeaderMap, body: Option<Json<PushReq>>) -> ApiResult<Value> {
    let who = app.is_admin(&h)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let n = app.notify(req.host_ids.as_deref()).len();
    app.audit(&who, "push_keys", &req.host_ids.as_ref().map_or("all hosts".to_string(), |h| format!("{} host(s)", h.len())), &format!("{n} notified"));
    Ok(Json(json!({"notified": n})))
}

/// Run each host's own `update_command` (set in the agent's config.toml). The server
/// only triggers it; it can never supply the command.
async fn run_update(State(app): St, h: HeaderMap, body: Option<Json<PushReq>>) -> ApiResult<Value> {
    let who = app.is_admin(&h)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let (started, skipped) = app.start_updates(req.host_ids.as_deref());
    app.audit(&who, "run_update", &req.host_ids.as_ref().map_or("all hosts".to_string(), |h| format!("{} host(s)", h.len())), &format!("{} started", started.len()));
    Ok(Json(json!({"started": started.len(), "skipped": skipped})))
}

const ICON_CACHE: &str = "public, max-age=86400";

async fn favicon_svg() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/svg+xml"), (header::CACHE_CONTROL, ICON_CACHE)], include_str!("favicon.svg"))
}

/// Also served as /favicon.ico: browsers that ignore <link rel="icon"> ask for that path and
/// accept PNG data there.
async fn favicon_png() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, ICON_CACHE)], include_bytes!("favicon.png").as_slice())
}

/// The page, with a fresh nonce on its one inline script and style block. The CSP below allows
/// only those, so injected script could not run, and forbids framing (clickjacking).
async fn index() -> Response {
    let nonce = random_token()[..32].to_string();
    let page = include_str!("ui.html")
        .replacen("<script>", &format!("<script nonce=\"{nonce}\">"), 1)
        .replacen("<style>", &format!("<style nonce=\"{nonce}\">"), 1);
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; style-src-attr 'unsafe-inline'; \
         img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    );
    ([(header::CONTENT_SECURITY_POLICY, csp)], Html(page)).into_response()
}

/// Runs for every request: slows down password / token guessing per client address, and adds
/// security headers to every response.
async fn guard(State(app): St, ConnectInfo(peer): ConnectInfo<SocketAddr>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let counted = path.starts_with("/api/") || path == "/agent/v1/register";
    let ip = client_ip(&app, req.headers(), peer);
    let mut resp = if counted && app.ip_blocked(&ip) {
        (StatusCode::TOO_MANY_REQUESTS, "too many failed attempts from this address; try again in a few minutes").into_response()
    } else {
        let r = CLIENT_IP.scope(ip.clone(), next.run(req)).await;
        if counted && r.status() == StatusCode::UNAUTHORIZED {
            app.ip_failed(&ip);
        }
        r
    };
    let h = resp.headers_mut();
    let mut set = |k: header::HeaderName, v: &'static str| {
        if !h.contains_key(&k) {
            h.insert(k, header::HeaderValue::from_static(v));
        }
    };
    set(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(header::X_FRAME_OPTIONS, "DENY");
    set(header::REFERRER_POLICY, "no-referrer");
    set(header::CONTENT_SECURITY_POLICY, "default-src 'none'; frame-ancestors 'none'");
    if path.starts_with("/api/") || path.starts_with("/agent/") || path == "/" {
        set(header::CACHE_CONTROL, "no-store");
    }
    resp
}

/// Agent routes that carry a body: check the host token BEFORE the body is read, so an
/// unauthenticated caller cannot make the server buffer megabytes per request.
async fn agent_auth(State(app): St, req: Request, next: Next) -> Response {
    match app.host_for_token(req.headers()) {
        Ok(_) => next.run(req).await,
        Err(e) => e.into_response(),
    }
}

fn build(app: Arc<App>) -> Router {
    // Everything an enrolled agent calls: authenticated before the request body is read.
    let agent = Router::new()
        .route("/agent/v1/desired", get(agent_desired))
        .route("/agent/v1/report", post(agent_report))
        .route("/agent/v1/update-result", post(agent_update_result))
        .route("/agent/v1/ws", get(agent_ws))
        .route("/agent/v1/job-result", post(jobs::agent_job_result).layer(DefaultBodyLimit::max(8 * 1024 * 1024)))
        .route_layer(middleware::from_fn_with_state(app.clone(), agent_auth));
    Router::new()
        .route("/", get(index))
        .route("/favicon.svg", get(favicon_svg))
        .route("/favicon.png", get(favicon_png))
        .route("/favicon.ico", get(favicon_png))
        .route("/agent/v1/register", post(register).layer(DefaultBodyLimit::max(64 * 1024)))
        .merge(agent)
        .route("/api/events", get(events))
        .route("/api/hosts", get(list_hosts).delete(delete_all_hosts))
        .route("/api/hosts/{id}", delete(delete_host))
        .route("/api/hosts/{id}/desired", get(host_desired))
        .route("/api/hosts/{id}/updates", get(list_update_runs))
        .route("/api/updates/{id}", get(get_update_run))
        .route("/api/keys", get(list_keys).post(add_key))
        .route("/api/keys/{id}", delete(delete_key).put(edit_key))
        .route("/api/grants", get(list_grants).post(add_grant))
        .route("/api/grants/{id}", delete(delete_grant))
        .route("/api/push", post(push))
        .route("/api/login", post(auth::login).layer(DefaultBodyLimit::max(8 * 1024)))
        .route("/api/logout", post(auth::logout))
        .route("/api/me", get(auth::me))
        .route("/api/me/password", post(auth::change_own_password))
        .route("/api/admins", get(auth::list_admins).post(auth::add_admin))
        .route("/api/admins/{id}", axum::routing::put(auth::edit_admin).delete(auth::delete_admin))
        .route("/api/audit", get(auth::list_audit))
        .route("/api/jobs", get(jobs::list_jobs).post(jobs::create_jobs))
        .route("/api/jobs/{id}", get(jobs::get_job))
        .route("/api/metrics/latest", get(metrics::latest))
        .route("/api/hosts/{id}/metrics", get(metrics::history))
        .route("/api/update", post(run_update))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .layer(middleware::from_fn_with_state(app.clone(), guard))
        .with_state(app)
}

/// `pubkey-server gen-cert`: create a self-signed certificate for LAN use.
fn gen_cert(args: Vec<String>) {
    let (mut sans, mut out) = (vec![], std::path::PathBuf::from("."));
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--san" => sans.push(it.next().unwrap_or_default()),
            "--out" => out = it.next().unwrap_or_default().into(),
            _ => {
                eprintln!("usage: pubkey-server gen-cert --san <dns-name-or-ip> [--san ...] [--out DIR]");
                std::process::exit(2)
            }
        }
    }
    if sans.is_empty() || sans.iter().any(|s| s.is_empty()) {
        eprintln!("error: give at least one --san: the DNS name(s) and/or IP address(es) agents will use to reach this server");
        std::process::exit(2);
    }
    let fail = |e: &dyn std::fmt::Display| -> ! {
        eprintln!("error: {e}");
        std::process::exit(1)
    };
    let mut params = rcgen::CertificateParams::new(sans.clone()).unwrap_or_else(|e| fail(&e));
    params.distinguished_name.push(rcgen::DnType::CommonName, "pubkey-server");
    params.not_before = rcgen::date_time_ymd(2020, 1, 1); // tolerate hosts with wrong clocks
    params.not_after = rcgen::date_time_ymd(2126, 12, 4); // ~100 years
    let key = rcgen::KeyPair::generate().unwrap_or_else(|e| fail(&e));
    let cert = params.self_signed(&key).unwrap_or_else(|e| fail(&e));

    let (crt, keyf) = (out.join("server.crt"), out.join("server.key"));
    if crt.exists() || keyf.exists() {
        fail(&format!("{} or {} already exists; refusing to overwrite", crt.display(), keyf.display()));
    }
    std::fs::create_dir_all(&out).unwrap_or_else(|e| fail(&e));
    std::fs::write(&crt, cert.pem()).unwrap_or_else(|e| fail(&e));
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::io::Write;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&keyf)
            .and_then(|mut f| f.write_all(key.serialize_pem().as_bytes()))
            .unwrap_or_else(|e| fail(&e));
    }
    let fp = sha256_hex_bytes(cert.der());
    println!("wrote {} and {} (valid for: {})", crt.display(), keyf.display(), sans.join(", "));
    println!("\nSHA-256 fingerprint: {fp}\n");
    println!("Start the server with:\n  PKM_TLS_CERT={} PKM_TLS_KEY={} pubkey-server\n", crt.display(), keyf.display());
    println!("Agent config (pick ONE):\n  ca_file = \"/etc/pubkey-agent/server.crt\"   # copy {} to each host\n  server_cert_sha256 = \"{fp}\"", crt.display());
}

#[tokio::main]
async fn main() {
    let mut argv = std::env::args().skip(1);
    if let Some(cmd) = argv.next() {
        if cmd == "gen-cert" {
            return gen_cert(argv.collect());
        }
        eprintln!("unknown command '{cmd}' (try: gen-cert)");
        std::process::exit(2);
    }
    let need = |k: &str| {
        std::env::var(k).ok().filter(|v| v.len() >= 16).unwrap_or_else(|| {
            eprintln!("error: {k} must be set (at least 16 characters)");
            std::process::exit(2)
        })
    };
    let admin = need("PKM_ADMIN_TOKEN");
    let enroll = need("PKM_ENROLL_TOKEN");
    for (name, v) in [("PKM_ADMIN_TOKEN", &admin), ("PKM_ENROLL_TOKEN", &enroll)] {
        if v.len() < 32 {
            eprintln!("WARNING: {name} is only {} characters; use at least 32 random ones, e.g. `openssl rand -hex 24`", v.len());
        }
    }
    if admin == enroll {
        eprintln!("WARNING: PKM_ADMIN_TOKEN and PKM_ENROLL_TOKEN are identical; every enrolled host could then act as an admin. Use two different secrets.");
    }
    let listen = std::env::var("PKM_LISTEN").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let db_path = std::env::var("PKM_DB").unwrap_or_else(|_| "pubkey.db".into());

    let db = Connection::open(&db_path).expect("open database");
    db.execute_batch(SCHEMA).expect("init schema");
    // Databases created by older versions lack the push-tracking columns.
    for (col, ty) in [
        ("push_ms", "INTEGER"),
        ("report_ms", "INTEGER"),
        ("can_update", "INTEGER NOT NULL DEFAULT 0"),
        ("update_state", "TEXT"),
        ("update_ms", "INTEGER"),
        ("update_detail", "TEXT"),
        ("caps", "TEXT"),
    ] {
        let has: bool = db
            .query_row("SELECT COUNT(*) FROM pragma_table_info('hosts') WHERE name = ?", [col], |r| r.get::<_, i64>(0))
            .map(|n| n > 0)
            .expect("inspect schema");
        if !has {
            db.execute(&format!("ALTER TABLE hosts ADD COLUMN {col} {ty}"), []).expect("migrate schema");
        }
    }
    // An earlier build stored last_seen in milliseconds for some updates; "Seen" expects seconds.
    let _ = db.execute("UPDATE hosts SET last_seen = last_seen / 1000 WHERE last_seen > 100000000000", []);
    let app = Arc::new(App {
        db: Mutex::new(db),
        admin_hash: sha256_hex(&admin),
        enroll_hash: sha256_hex(&enroll),
        trust_proxy: std::env::var("PKM_TRUST_PROXY").as_deref() == Ok("1"),
        hub: Mutex::new(HashMap::new()),
        next_conn: AtomicU64::new(1),
        login_fail: Mutex::new(HashMap::new()),
        last_metric: Mutex::new(HashMap::new()),
        events: tokio::sync::broadcast::channel(64).0,
        activity: Mutex::new(HashMap::new()),
        last_metrics_event: Mutex::new(0),
        ip_fail: Mutex::new(HashMap::new()),
        hash_sem: tokio::sync::Semaphore::new(4),
        audit_retention_days: env_days("PKM_AUDIT_RETENTION_DAYS", 365),
        jobs_retention_days: env_days("PKM_JOBS_RETENTION_DAYS", 90),
        metrics_retention_days: std::env::var("PKM_METRICS_RETENTION_DAYS").ok().and_then(|v| v.parse().ok()).filter(|d: &i64| *d > 0).unwrap_or(30),
    });
    {
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                app.prune_metrics();
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            }
        });
    }

    {
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                app.drop_silent_agents();
            }
        });
    }

    let svc = build(app).into_make_service_with_connect_info::<SocketAddr>();
    match (std::env::var("PKM_TLS_CERT"), std::env::var("PKM_TLS_KEY")) {
        (Ok(cert), Ok(key)) => {
            let addr: SocketAddr = listen.parse().expect("PKM_LISTEN must be ip:port when TLS is enabled");
            let cfg = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key)
                .await
                .unwrap_or_else(|e| {
                    eprintln!("error: cannot load TLS cert/key ({cert}, {key}): {e}");
                    std::process::exit(2)
                });
            if let Some(der) = std::fs::read_to_string(&cert).ok().and_then(|p| pem_first_cert_der(&p)) {
                println!("TLS certificate SHA-256 fingerprint: {}", sha256_hex_bytes(&der));
            }
            println!("pubkey-server listening on https://{listen} (db: {db_path})");
            axum_server::bind_rustls(addr, cfg).serve(svc).await.unwrap();
        }
        (Err(_), Err(_)) => {
            eprintln!("WARNING: PKM_TLS_CERT/PKM_TLS_KEY not set - serving plain HTTP. Tokens and keys are NOT encrypted unless a TLS proxy sits in front.");
            let listener = tokio::net::TcpListener::bind(&listen).await.expect("bind");
            println!("pubkey-server listening on http://{listen} (db: {db_path})");
            axum::serve(listener, svc).await.unwrap();
        }
        _ => {
            eprintln!("error: set both PKM_TLS_CERT and PKM_TLS_KEY, or neither");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    const NU: (Option<&str>, Option<i64>, &str) = (None, None, "");
    use super::*;
    const OK: fn() -> Value = || json!([{"user":"a","ok":true,"message":"x"}]);
    const BAD: fn() -> Value = || json!([{"user":"a","ok":true,"message":"x"},{"user":"ghost","ok":false,"message":"no such user"}]);

    #[test]
    fn forwarded_for_uses_the_proxys_entry_not_the_clients() {
        // the client sent "1.2.3.4"; the proxy appended the real peer
        assert_eq!(last_forwarded("1.2.3.4, 203.0.113.9").as_deref(), Some("203.0.113.9"));
        assert_eq!(last_forwarded("203.0.113.9").as_deref(), Some("203.0.113.9"));
        assert_eq!(last_forwarded("2001:db8::1").as_deref(), Some("2001:db8::1"));
        assert_eq!(last_forwarded("1.2.3.4, not-an-ip"), None);
        assert_eq!(last_forwarded(""), None);
    }

    #[test]
    fn silence_limit_scales_with_interval() {
        assert_eq!(silence_limit_ms(5_000), 30_000); // floor
        assert_eq!(silence_limit_ms(60_000), 190_000);
        assert_eq!(silence_limit_ms(3_600_000), 3 * 3_600_000 + 10_000);
    }

    #[test]
    fn offline_is_always_grey() {
        assert_eq!(push_status(false, Some(1), Some(2), &OK(), NU, 10).0, "offline");
        assert_eq!(push_status(false, None, None, &json!([]), NU, 10).0, "offline");
    }
    #[test]
    fn answered_push_is_green_or_red() {
        assert_eq!(push_status(true, Some(100), Some(200), &OK(), NU, 300).0, "ok");
        let (s, d) = push_status(true, Some(100), Some(200), &BAD(), NU, 300);
        assert_eq!(s, "failed");
        assert!(d.contains("ghost: no such user"), "{d}");
    }
    #[test]
    fn unanswered_push_waits_then_fails() {
        assert_eq!(push_status(true, Some(1000), Some(500), &OK(), NU, 1000 + 5_000).0, "waiting");
        assert_eq!(push_status(true, Some(1000), None, &OK(), NU, 1000 + 5_000).0, "waiting");
        assert_eq!(push_status(true, Some(1000), Some(500), &OK(), NU, 1000 + PUSH_REPLY_TIMEOUT_MS + 1).0, "failed");
    }
    #[test]
    fn startup_sync_counts_when_never_pushed() {
        assert_eq!(push_status(true, None, Some(5), &OK(), NU, 10).0, "ok");
        assert_eq!(push_status(true, None, Some(5), &BAD(), NU, 10).0, "failed");
        assert_eq!(push_status(true, None, None, &json!([]), NU, 10).0, "idle");
    }

    #[test]
    fn update_status() {
        let up = |s: &'static str, ms: i64| (Some(s), Some(ms), "exit status 100");
        // running: amber even while offline (rebooting)
        assert_eq!(push_status(false, None, None, &json!([]), up("running", 1000), 2000), ("updating", "Update in progress".into()));
        assert_eq!(push_status(true, Some(1), Some(2), &OK(), up("running", 1000), 2000).0, "updating");
        // never finishes -> failed
        assert_eq!(push_status(false, None, None, &json!([]), up("running", 1000), 1000 + UPDATE_TIMEOUT_MS + 1).0, "failed");
        // failed command -> red (while online), grey when offline
        let (s, d) = push_status(true, None, Some(2), &OK(), up("failed", 1000), 2000);
        assert_eq!(s, "failed");
        assert!(d.contains("exit status 100"), "{d}");
        assert_eq!(push_status(false, None, None, &json!([]), up("failed", 1000), 2000).0, "offline");
        // finished ok -> back to normal logic (green)
        assert_eq!(push_status(true, None, Some(2), &OK(), up("ok", 1000), 2000).0, "ok");
    }
}
